#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check RV64 register argument setup for string, bytes and slice values."""

import argparse
from hashlib import sha256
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
PROGRAM = r'''struct Receiver { bias uint }
struct Result { first, second, third, fourth, fifth uint }
struct Wide { head uint, storage byte[4096], tail uint }
type ResultError = rejected | done

view_mix(x uint, text str, y int, data bytes, z uint, nums const []i16, w int, alias str) int:
 sum = (x*3 + (text[0] as uint)*5 + text.len*7 + (data[1] as uint)*11 + data.len*13 + z*17) as int
 sum += y*19 + (nums[1] as int)*23 + (nums.len as int)*29 + w*31
 sum += (alias[2] as int)*37 + (alias.len as int)*41
 sum

Receiver.build(x uint, text str, y int, nums const []i16, z uint, other str) Result!ResultError:
 if x == 0: fail rejected
 if z == 0: fail done
 Result{first=self.bias+x+text.len second=text[0] as uint third=(y-nums[0] as int+100) as uint fourth=other[1] as uint fifth=z+nums.len}

iface Builder:
 checksum(text str, nums const []i16, key uint) int

Receiver.checksum(text str, nums const []i16, key uint) int:
 (self.bias*3 + text[1] as uint + key*5) as int + nums[2] as int

dispatch(value Builder, text str, nums const []i16) int:
 value.checksum(text,nums,37)

stacked(a uint, b str, c, d, e, f, g uint, h str, i uint) uint:
 a + (b[1] as uint) * 2 + c*3 + d*5 + e*7 + f*11 + g*13 + (h[0] as uint)*17 + i*19

wide(value Wide, text str, completion uint) uint:
 value.head * 3 + (value.storage[4095] as uint)*5 + value.tail*7 + (text[2] as uint)*11 + completion*13

indirect(call fn(uint,str,int,bytes,uint,const []i16,int,str) int, text str, data bytes, a const []i16) int:
 call(9,text,-8,data,13,a,-6,text)

rebind(text str, other str) uint:
 text = other
 text.len + text[0] as uint

main() int uses io:
 text = if args_len()==1: "AbQ" elif arg(1)=="short": "z" else: "9z!"
 raw byte[4] = [0,31,128,255]
 byte_view bytes = raw[1..4]
 nums i16[4] = [-9,-201,250,320]
 receiver = Receiver{bias=601}
 f fn(uint,str,int,bytes,uint,const []i16,int,str) int = view_mix
 print_i(view_mix(9,text,-8,byte_view,13,nums[..],-6,text))
 print_i(indirect(f,text,byte_view,nums[..]))
 print_u(stacked(3,text,5,7,11,13,17,text,19))
 large Wide
 large.head=41
 large.storage[4095]=217
 large.tail=43
 print_u(wide(large,text,47))
 result = receiver.build(7,text,-3,nums[..],79,text) catch {rejected|done: Result{first=0 second=0 third=0 fourth=0 fifth=0}}
 print_u(result.first * 5 + result.second * 7 + result.third * 11 + result.fourth * 13 + result.fifth * 17)
 print_i(dispatch(&receiver,text,nums[..]))
 print_u(rebind(text,"wxyz"))
 print_u(text[0] as uint)
 0
'''



def expected(text: bytes) -> bytes:
    first, second, third = text
    size = len(text)
    mix = (9*3 + first*5 + size*7 + 128*11 + 3*13 + 13*17 - 8*19
           - 201*23 + 4*29 - 6*31 + third*37 + size*41)
    stack = 3 + second*2 + 5*3 + 7*5 + 11*7 + 13*11 + 17*13 + first*17 + 19*19
    wide = 41*3 + 217*5 + 43*7 + third*11 + 47*13
    result = (601+7+size)*5 + first*7 + (-3+9+100)*11 + second*13 + (79+4)*17
    iface = 601*3 + second + 37*5 + 250
    return "".join(f"{n}\n" for n in (mix, mix, stack, wide, result, iface, 4+ord("w"), first)).encode()


def direct_copies(asm: str) -> set[str]:
    # view_mix is the first emitted function. Require each pair of stores to
    # write adjacent words directly into its frame slot.
    ops = re.findall(r"^\s*[a-f0-9]+:\s+(\S+)[ \t]+([^\n]+)", asm, re.M)[:56]
    found = set()
    imm = r"(-?(?:0x[0-9a-f]+|[0-9]+))"
    load = re.compile(rf"t5,\s*{imm}\((a[0-7])\)")
    store = re.compile(rf"t5,\s*{imm}\((?:s0|fp)\)")
    for i in range(len(ops) - 3):
        seq = ops[i:i+4]
        if [op for op, _ in seq] != ["ld", "sd", "ld", "sd"]:
            continue
        a, b, c, d = (p.fullmatch(arg.strip()) for (_, arg), p in zip(seq, (load, store, load, store)))
        if (a and b and c and d and a[2] == c[2] and int(a[1], 0) == 0 and int(c[1], 0) == 8
                and int(b[1], 0) < 0 and int(d[1], 0) == int(b[1], 0) + 8):
            found.add(a[2])
    return found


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
    with tempfile.TemporaryDirectory(prefix="qq_rv64_register_descriptors_") as tmp:
        work = Path(tmp)
        src, exe, proof = work / "abi.qq", work / "abi", work / "proof.json"
        src.write_text(PROGRAM)
        subprocess.run([args.qq.resolve(), "build", "--release", "-O3", "-t", TARGET, "--verify-output",
                        "--receipt", proof, "-o", exe, src], cwd=ROOT,
                       env=dict(os.environ, QQ_STD=str(ROOT / "std")), check=True, timeout=60)
        receipt = json.loads(proof.read_text())
        assert receipt["backend_verified"] and receipt["target"] == TARGET and receipt["release"], receipt
        assert receipt["artifact_sha256"] == sha256(exe.read_bytes()).hexdigest(), receipt
        for arg, text in (((), b"AbQ"), (("alt",), b"9z!"), (("short",), None)):
            run = subprocess.run([*runner, exe, *arg], capture_output=True, timeout=10)
            want = (0, expected(text), b"") if text else (1, b"", b"qq trap 0x05\n")
            assert (run.returncode, run.stdout, run.stderr) == want, (arg, run, want)
        asm = subprocess.check_output([objdump, "-d", "--no-show-raw-insn", exe], text=True, timeout=10)
        wanted = {"a1", "a3", "a5", "a7"}
        got = direct_copies(asm)
        assert wanted <= got, f"expected direct descriptor copies from {sorted(wanted)}, got {sorted(got)}"
        print("PASS RV64 register descriptor copies, call conventions, and bounds trap")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
