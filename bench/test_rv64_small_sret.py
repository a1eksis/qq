#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check direct RV64 copies of small aggregate return values."""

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
PROGRAM = r'''
struct Pair: x, y uint
struct One: x uint
struct Holder: value Pair, label str
struct Tiny: x, y i16
struct Big: x, y, z uint
type CopyError = stopped

pick(p, q const *Pair, early bool) Pair:
 if early: return *q
 *p

Holder.copy_value() Pair: self.value
Holder.copy_label() str: label

one(p const *One) One: *p
keep(s const []u16) const []u16: s

target(p const *Pair, stop bool) Pair!CopyError:
 if stop: fail stopped
 return *p

cleanup(p *Pair) Pair:
 defer p.x += 100
 *p

checked(p const *Pair) Pair ens ret.x == 7: *p

tiny(p const *Tiny) Tiny: *p
big(p const *Big) Big: *p

main() uses io:
 p = Pair{7,90}
 h = Holder{value=Pair{4,53} label=if args_len() == 1: "ab" else: "longer"}
 q = Pair{11,131}
 lead = pick(&p, &q, true)
 p = pick(&p, &q, false)
 print_u(lead.x * 7 + lead.y * 13 + p.x * 17 + p.y)
 part = h.copy_value()
 print_u(part.x * 11 + part.y)
 puts(h.copy_label())
 unit = One{105}
 print_u(one(&unit).x)
 samples u16[3] = [13, 177, 38]
 v = keep(samples[..])
 i = if args_len() == 1: 1 elif arg(1) == "bounds": args_len()+2 else: 2
 print_u(v.len + v[i] as uint)
 v1 = target(&p, args_len() != 1) catch { stopped: Pair{701,702} }
 print_u(v1.x + v1.y * 2)
 if args_len() == 3: p.x = 6
 good = checked(&p)
 print_u(good.x + good.y)
 old = cleanup(&p)
 print_u(old.x + p.x)
 t = Tiny{-11, 101}
 print_i(tiny(&t).x as int)
 b = Big{6, 7, 800}
 print_u(big(&b).z)
'''

CASES = (
    ((), 0, b"1989\n97\nab\n105\n180\n187\n97\n114\n-11\n800\n", b""),
    (("alt",), 0, b"1989\n97\nlonger\n105\n41\n2105\n97\n114\n-11\n800\n", b""),
    (("bounds",), 1, b"1989\n97\nlonger\n105\n", b"qq trap 0x05\n"),
    (("alt", "contract"), 1, b"1989\n97\nlonger\n105\n41\n2105\n", b"qq trap 0x03\n"),
)


def check_pick(asm: str) -> None:
    # The first emitted function is pick. Its return needs no frame.
    insn = re.compile(r"^\s*[0-9a-f]+:[ \t]+([\w.]+)(?:[ \t]+(.*))?$")
    memory = re.compile(r"(\w+),\s*(\w+)\((\w+)\)")
    accesses = []
    for line in asm.splitlines():
        if not (m := insn.match(line)):
            continue
        op, args = m[1], m[2] or ""
        assert not re.search(r"\b(sp|s0|fp)\b", args), f"pick uses a frame: {line}"
        if op in {"ld", "sd"}:
            form = memory.fullmatch(args.strip())
            assert form, line
            accesses.append((op, form[1], int(form[2], 0), form[3]))
        if op == "ret":
            # An overlapping source remains valid until both words are loaded.
            assert [a[0] for a in accesses] == ["ld", "ld", "sd", "sd"], accesses
            assert [a[2] for a in accesses] == [0, 8, 0, 8], accesses
            assert [a[1] for a in accesses[:2]] == [a[1] for a in accesses[2:]], accesses
            assert accesses[0][3] == accesses[1][3] and accesses[2][3] == accesses[3][3], accesses
            return
    raise AssertionError("could not locate the first return in pick")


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
    with tempfile.TemporaryDirectory(prefix="qq_rv64_small_sret_") as tmp:
        work = Path(tmp)
        src, exe, proof = work / "ret.qq", work / "ret", work / "proof.json"
        src.write_text(PROGRAM)
        build = [args.qq.resolve(), "build", "--release", "-O3", "-t", TARGET,
                 "--verify-output", "--receipt", proof, "-o", exe, src]
        subprocess.run(build, cwd=ROOT, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                       check=True, timeout=60)
        receipt = json.loads(proof.read_text())
        assert receipt["backend_verified"] and receipt["target"] == TARGET and receipt["release"], receipt
        assert receipt["artifact_sha256"] == sha256(exe.read_bytes()).hexdigest(), receipt
        assert receipt["bounds_retained"] > 0, receipt
        for argv, rc, out, err in CASES:
            run = subprocess.run([*runner, exe, *argv], capture_output=True, timeout=10)
            assert (run.returncode, run.stdout, run.stderr) == (rc, out, err), (argv, run)
        asm = subprocess.check_output([objdump, "-d", "--no-show-raw-insn", exe], text=True, timeout=10)
        check_pick(asm)
        print("PASS RV64 small aggregate returns, bounds, postconditions and cleanup")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
