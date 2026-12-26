#!/usr/bin/env python3
"""Check that a repeated x86-64 bounds comparison leaves the first trap intact."""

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
SOURCE = ROOT / "bench" / "fixtures" / "x64_duplicate_bounds.qq"
RECORDS = ROOT / "selfhost" / "tests" / "x64_duplicate_bounds.qq"
TARGET = "x86_64-linux"
_INSN = re.compile(r"^[ \t]*([0-9a-f]+):[ \t]+(?:[0-9a-f]{2}[ \t]+)+([a-z][a-z0-9]*)[ \t]*(.*)$", re.M)
_BYTE_REF = re.compile(r"byteptr(\[[^]]+\])")


def load_store_guards(assembly):
    """Locate a checked byte load and its conditional zero store."""
    ins = [(int(addr, 16), op, operand.split("#", 1)[0].replace(" ", "").lower())
           for addr, op, operand in _INSN.findall(assembly)]
    found = []
    for start in range(len(ins) - 7):
        cmp, guard, load, test, skip = ins[start:start + 5]
        if (cmp[1], guard[1], load[1], test[1], skip[1]) != ("cmp", "jae", "movzx", "test", "je"):
            continue
        reference = _BYTE_REF.search(load[2])
        if reference is None:
            continue
        store = start + 5
        repeated = ins[store][1:] == cmp[1:] and ins[store + 1][1:] == guard[1:]
        if repeated:
            store += 2
        address, opcode, operand = ins[store]
        if opcode == "mov" and operand in {f"byteptr{reference[1]},0x0", f"byteptr{reference[1]},0"}:
            found.append((cmp[0], address, repeated))
    return found


def run(argv, **kwargs):
    return subprocess.run(argv, capture_output=True, text=True, timeout=90, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--stage0", type=Path)
    parser.add_argument("--objdump", default=_objdump_cmd())
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        parser.error("requires a native x86-64 Linux or compatible runner")
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq-x64-duplicate-bounds-") as tmp:
        exe = Path(tmp) / "bounds"
        receipt = exe.with_suffix(".json")
        built = run([args.qq.resolve(), "build", "--release", "--verify-output", "-t", TARGET,
                     "--receipt", receipt, "-o", exe, SOURCE], env=settings)
        assert built.returncode == 0, built.stderr
        assert json.loads(receipt.read_text(encoding="utf-8"))["backend_verified"]
        normal = run([*runner, exe])
        assert (normal.returncode, normal.stdout, normal.stderr) == (0, "24\n55\n10\n16\n7\n13\n", ""), normal
        for mode in ("first", "index", "length", "join"):
            trapped = run([*runner, exe, mode])
            assert (trapped.returncode, trapped.stdout, trapped.stderr) == (1, "", "qq trap 0x05\n"), (mode, trapped)
        disassembled = run([args.objdump, "-d", "-M", "intel", exe])
        assert disassembled.returncode == 0, disassembled.stderr
        guards = load_store_guards(disassembled.stdout)
        assert len(guards) == 1, guards
        assert not guards[0][2], "the checked zero store still has a repeated bounds comparison"
    if args.stage0 is not None:
        for compiler in (args.stage0.resolve(), args.qq.resolve()):
            records = run([compiler, "test", "--json", "-t", "interp", RECORDS], env=settings)
            assert records.returncode == 0, records.stderr
            cases = json.loads(records.stdout)
            assert (cases["total"], cases["passed"], cases["failed"]) == (1, 1, 0), cases
    print("PASS x86-64 repeated bounds comparison and retained traps")


if __name__ == "__main__":
    main()
