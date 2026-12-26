#!/usr/bin/env python3
"""Check deferred AArch64 iterator loads and by-value snapshots."""
import argparse
from pathlib import Path
import os
import re
import subprocess
import tempfile

from direct_host import direct_runner
from validate_bins import _objdump_cmd

ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-linux"
EXPECTED = b"3895:18:110\n903:1807:6:901\n"
SOURCE = r"""import std/io

struct Item: key uint, tag str, amount, cut uint

// The address and index identify an item in the same live array.
replace(base, i uint) uint uses mem:
 trust:
  row = (base + i * Item.size) as *Item
  row.amount = 900 + i
  row.key = 600 + i
  row.tag = "altered"
  row.amount

indexed(rows const []Item, base uint) uint uses mem:
 score = 0
 for i, row in rows:
  if row.cut < 347: continue
  score += replace(base, i)
  for j..3:
   if j == 1: continue
   score += row.key + row.amount + row.tag.len + j
  if row.key == 35: continue
  score += i
 score

counted(rows []Item) uint:
 score = 0
 for row in rows:
  if row.cut < 353 || row.key == 35: continue
  score += row.amount + row.tag.len
  if row.key == 19: break
 score

reject_and_replace(base, i, cut uint) bool uses mem:
 _ = replace(base, i)
 cut < 359

effectful(rows const []Item, base uint) uint uses mem:
 score = 0
 for i, row in rows:
  if reject_and_replace(base, i, row.cut): continue
  score += row.key + row.amount + row.tag.len
 score

checked(rows []Item, flags const []uint) uint:
 score = 0
 for i, row in rows:
  if row.cut < 367 || flags[i] == 0: continue
  score += row.amount
 score

cleanup(rows []Item, flags []uint) uint:
 score = 0
 for i, row in rows:
  if row.cut < 373:
   defer: flags[0] += i + 1
   continue
  score += row.amount
 score

main() uses io alloc mem:
 rows = [Item{1, "x", 11, 340}, Item{35, "yy", 12, 359}, Item{8, "zzz", 13, 350},
         Item{19, "wwww", 14, 381}, Item{4, "eeeee", 15, 382}]
 flags = [1, 1, 0, 1, 0]
 if args_len() > 1:
  _ = checked(rows[..], flags[..1])
  return
 hits = [0]
 assert(counted(rows[..0]) == 0)
 preserved = rows
 p = (rows[..]).ptr as uint
 q = (preserved[..]).ptr as uint
 io.println(f"{indexed(rows[..], p)}:{counted(preserved[..])}:{effectful(preserved[..], q)}")
 io.println(f"{checked(rows[..], flags[..])}:{cleanup(rows[..], hits[..])}:{hits[0]}:{rows[1].amount}")
"""


def run(*args, **kwargs):
    return subprocess.run(args, cwd=ROOT, capture_output=True, timeout=60, **kwargs)


def check_output(*cmd):
    p = run(*cmd, check=True)
    assert p.stdout == EXPECTED, (cmd, p.stdout, p.stderr)


def check_bounds(*cmd):
    p = run(*cmd, "bounds")
    bounds = b"bounds" in p.stderr.lower() or p.stderr == b"qq trap 0x05\n"
    assert p.returncode and bounds, (cmd, p.returncode, p.stdout, p.stderr)


def check_loads(exe):
    a = run(_objdump_cmd(), "-d", "--no-show-raw-insn", exe, check=True, text=True).stdout
    words = {int(pc, 16): (op, args.strip()) for pc, op, args in
             re.findall(r"^[ \t]*([0-9a-f]+):[ \t]+(\w+(?:\.\w+)?)[ \t]*([^\n/]*)", a, re.M)}
    guard, = (pc for pc, (op, args) in words.items()
              if op == "cmp" and args.split()[-1] in ("#347", "#0x15b"))
    condition = words[guard][1].split(",")[0]
    (load, base), = ((pc, m[1]) for pc in range(guard - 24, guard, 4)
                     if words.get(pc, (None, None))[0] == "ldr"
                     and (m := re.fullmatch(rf"{condition},\s*\[(x\d+),\s*#(?:32|0x20)\]", words[pc][1])))

    def copied(pc):
        op, args = words.get(pc, ("", ""))
        if op not in ("ldr", "ldp"):
            return None
        match = re.search(rf"\[{base}(?:,\s*#(0x[0-9a-f]+|[0-9]+))?\]", args)
        if match:
            return int(match[1] or "0", 0)
        return None

    branch, target = words[guard + 4]
    if branch in ("b.cs", "b.hs"):
        accepted = int(target.split()[0], 16)
    else:
        assert branch in ("b.cc", "b.lo"), branch
        accepted = guard + 8
    eager = [pc for pc in range(load + 4, guard, 4) if copied(pc) in (0, 8, 24)]
    assert not eager, "AArch64 snapshots payload before the iterator guard"
    before_call = []
    for pc in range(accepted, accepted + 32, 4):
        if words[pc][0] == "bl":
            break
        before_call.append(copied(pc))
    assert {0, 8, 24} <= set(before_call), "AArch64 misses payload fields before the accepted call"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        parser.error("requires AArch64 Linux or qemu-aarch64")
    os.environ.update(QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1")
    with tempfile.TemporaryDirectory(prefix="qq-a64-iter-guard-") as temp:
        root = Path(temp)
        src = root / "guard.qq"
        src.write_text(SOURCE, encoding="utf-8")
        for compiler in (args.stage0.resolve(), args.selfhost.resolve()):
            cmd = (compiler, "run", "-t", "interp", src)
            check_output(*cmd)
            check_bounds(*cmd)
        for flags in ((), ("--release",), ("--release", "-g")):
            exe = root / "guard"
            run(args.selfhost.resolve(), "build", *flags, "--verify-output", "-t", TARGET,
                "-o", exe, src, check=True)
            check_output(*runner, exe)
            check_bounds(*runner, exe)
            if flags == ("--release",):
                check_loads(exe)
    print("PASS AArch64 iterator guard load placement, snapshots, continues and checked access")


if __name__ == "__main__":
    main()
