#!/usr/bin/env python3
"""Check the reused AArch64 predicate value and the remaining bounds traps."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from direct_host import direct_runner
from validate_bins import _objdump_cmd

ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-linux"
SOURCE = """shift(a []uint, in_j, lo, key uint) uint:
 j=in_j
 while j>lo && a[j-1]>key:
  a[j]=a[j-1]
  j--
 return j

shift_skip(a []uint, in_j, key uint) uint:
 j=in_j
 while j==0 || a[j-1]>key:
  a[j]=a[j-1]
  j--
 return j

main() uses io:
 a uint[4]
 a[0]=1
 a[1]=3
 a[2]=7
 a[3]=99
 j=3
 lo=0
 key=2
 if args_len()>1:
  mode=arg(1)
  if mode=="src": j=5
  if mode=="dst": j=4
  if mode=="skip" { j=4; key=99 }
  if mode=="guard" { j=5; lo=5 }
  if mode=="zero": j=0
  if mode=="alternate": _=shift_skip(a[..],0,2)
 end_j=shift(a[..],j,lo,key)
 print_u(end_j)
 for i..4: print_u(a[i])
"""
START = b"1\n3\n7\n99\n"
TRAP = (1, b"", b"qq trap 0x05\n")
CASES = {
    "": (0, b"1\n1\n3\n3\n7\n", b""),
    "src": TRAP,
    "dst": TRAP,
    "skip": (0, b"4\n" + START, b""),
    "guard": (0, b"5\n" + START, b""),
    "zero": (0, b"0\n" + START, b""),
    "alternate": TRAP,
}


def target(pc, word):
    imm = (word >> 5) & 0x7FFFF
    return pc + 4 * ((imm ^ 0x40000) - 0x40000)


def checked_predicate(words, branch):
    sub, cmp, trap, load, test, jump = (words.get(p, 0) for p in range(branch - 20, branch + 4, 4))
    if (sub & 0xFFFFFC00, cmp & 0xFFE0FC1F, trap & 0xFF00001F, load & 0xFFE0FC00,
            test & 0xFFE0FC1F, jump & 0xFF000010) != (
            0xD1000400, 0xEB00001F, 0x54000002, 0xF8607800, 0xEB00001F, 0x54000000):
        return None
    result = load & 31
    if any(r != result for r in (sub & 31, (cmp >> 5) & 31, (load >> 16) & 31, (test >> 5) & 31)):
        return None
    return (result, (load >> 5) & 31, (cmp >> 16) & 31, target(branch - 12, trap))


def check_loop(objdump, binary, reload):
    asm = subprocess.check_output([objdump, "-d", binary], text=True)
    words = {int(pc, 16): int(w, 16) for pc, w in re.findall(
        r"(?m)^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+", asm)}
    for pc, w in words.items():
        if (w & 0xFF00001F) != 0x54000008:
            continue
        header = target(pc, w)
        if header >= pc:
            continue
        initial = checked_predicate(words, header - 4)
        latch = checked_predicate(words, pc)
        if initial is None or initial != latch:
            continue
        result, base, bound, trap = latch
        cmp, branch = (words.get(header + i, 0) for i in (0, 4))
        index = (cmp >> 5) & 31
        if (cmp != 0xEB00001F | (bound << 16) | (index << 5)
                or (branch & 0xFF00001F) != 0x54000002 or target(header + 4, branch) != trap):
            continue
        store = 0xF8207800 | (index << 16) | (base << 5) | result
        load = 0xF8607800 | (result << 16) | (base << 5) | result
        body = [words.get(header + i, 0) for i in range(8, min(40, pc - header), 4)]
        if store in body:
            before_store = body[:body.index(store)]
            assert not any(w & 0xFC000000 == 0x94000000 for w in before_store), (binary, "unexpected call")
            assert before_store.count(load) == int(reload), (binary, "unexpected loop-body load count")
            return
    raise AssertionError("missing guarded store with both incoming checked reads")


def check(qq, objdump, tmp):
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        raise RuntimeError("requires AArch64 Linux or qemu-aarch64")
    volatile = SOURCE.replace("a[j]=a[j-1]", "a[j]=trust { load(&a[j-1]) }")
    inlined = "read(p const *uint) uint: trust { load(p) }\n\n" + SOURCE.replace(
        "a[j]=a[j-1]", "a[j]=read(&a[j-1])")
    asm = SOURCE.replace("in_j, lo, key uint) uint:\n",
                         "in_j, lo, key uint) uint uses mmio:\n asm_u32(0xd503201f)\n")
    asm = asm.replace("main() uses io:", "main() uses io mmio:")
    for name, text in (("checked", SOURCE), ("volatile", volatile), ("inlined", inlined), ("asm", asm)):
        source, exe, receipt = tmp / f"{name}.qq", tmp / name, tmp / f"{name}.json"
        source.write_text(text)
        subprocess.run([qq, "build", "--release", "--verify-output", "--receipt", receipt,
                        "-t", TARGET, "-o", exe, source], check=True, timeout=30)
        data = json.loads(receipt.read_text())
        assert (data["target"], data["backend_verified"], data["release"], data["artifact_sha256"]) == (
            TARGET, True, True, sha256(exe.read_bytes()).hexdigest()), data
        for mode, expected in CASES.items():
            args = [mode] if mode else []
            run = subprocess.run([*runner, exe, *args], capture_output=True, timeout=10)
            assert (run.returncode, run.stdout, run.stderr) == expected, (name, mode, run, expected)
        check_loop(objdump, exe, reload=name != "checked")
        print(f"PASS verified AArch64 {name} loop and {len(CASES)} execution outcomes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--objdump", default=None)
    args = parser.parse_args()
    objdump = args.objdump or shutil.which("aarch64-linux-gnu-objdump") or _objdump_cmd()
    with tempfile.TemporaryDirectory(prefix="qq_a64_checked_index_") as tmp:
        check(args.qq.resolve(), objdump, Path(tmp))
