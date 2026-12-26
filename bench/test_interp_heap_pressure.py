#!/usr/bin/env python3
"""Check heap reuse under pressure in both interpreters."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SOURCE = """import std/os
import std/vec

MIB = 1_048_576
CHUNK = 3*MIB

_seed(split bool) (vec.Vec<byte>,vec.Vec<byte>) uses alloc:
 use a=vec.with_cap<byte>(CHUNK)
 middle=if split: vec.with_cap<byte>(MIB) else: vec.new<byte>()
 use b=vec.with_cap<byte>(CHUNK)
 use c=vec.with_cap<byte>(CHUNK)
 tail=vec.with_cap<byte>(CHUNK)
 a.push(4); b.push(5); c.push(6); tail.push(7)
 if split: middle.push(8)
 assert(a[0]+b[0]+c[0]==15)
 (middle,tail)

_reuse(tail const *vec.Vec<byte>, size, idx uint) uses alloc:
 use buf=vec.zeros<byte>(size)
 assert(tail[0]==7)
 assert(buf[idx]==0)
 buf[idx]=42
 assert(tail[0]==7)
 assert(buf[idx]==42)

_seed_tail() vec.Vec<byte> uses alloc:
 use left=vec.with_cap<byte>(6*MIB)
 use right=vec.with_cap<byte>(6*MIB)
 guard=vec.with_cap<byte>(1)
 left.push(17); right.push(29); guard.push(55)
 assert(left[0]==17 && right[0]==29)
 guard

_reuse_tail(count uint) uses alloc io:
 use guard=_seed_tail()
 puts("seeded")
 use first=vec.zeros<byte>(7*MIB)
 first[0]=11; first[7*MIB-1]=22
 puts("first live")
 use rest=vec.zeros<byte>(count)
 assert(rest[0]==0 && rest[count-1]==0)
 rest[0]=33; rest[count-1]=44
 assert(first[0]==11 && first[7*MIB-1]==22)
 assert(rest[0]==33 && rest[count-1]==44)
 assert(guard[0]==55)
 puts("tail live")

_seed_frontier(single,blocked bool) vec.Vec<byte> uses alloc:
 use left=vec.with_cap<byte>(if single: 8*MIB else: 4*MIB)
 use right=vec.with_cap<byte>(if single: 0 else: 4*MIB)
 left.push(9)
 if !single: right.push(17)
 assert(left[0]==9)
 if !single: assert(right[0]==17)
 if blocked: return vec.with_cap<byte>(MIB)
 vec.new<byte>()

_frontier(single,blocked bool) uses alloc io:
 use prefix=vec.with_cap<byte>(MIB)
 prefix.push(31)
 use guard=_seed_frontier(single,blocked)
 if blocked: guard.push(27)
 puts("frontier seeded")
 use large=vec.zeros<byte>(11*MIB)
 large[0]=42; large[11*MIB-1]=51
 use suffix=vec.zeros<byte>(MIB)
 suffix[0]=61
 assert(prefix[0]==31 && large[0]==42 && large[11*MIB-1]==51 && suffix[0]==61)
 if blocked: assert(guard[0]==27)
 puts("frontier reused")

_grow_frontier(blocked bool) uses alloc io:
 use buf=vec.with_cap<byte>(6*MIB)
 buf.push(31)
 use guard=vec.with_cap<byte>(if blocked: 1 else: 0)
 if blocked: guard.push(57)
 puts("growth seeded")
 buf.grow_zeros(6*MIB+1)
 assert(buf[0]==31 && buf[6*MIB]==0)
 buf[6*MIB]=42
 use next=vec.with_cap<byte>(MIB)
 next.push(61)
 assert(buf[6*MIB]==42 && next[0]==61)
 if blocked: assert(guard[0]==57)
 puts("frontier grown")

main() uses alloc io:
 arg=os.argv(1)
 if arg=="realloc-frontier" || arg=="realloc-guard":
  _grow_frontier(arg=="realloc-guard")
  return
 if arg=="frontier" || arg=="frontier-single" || arg=="frontier-guard":
  _frontier(arg=="frontier-single",arg=="frontier-guard")
  return
 if arg=="tail" { _reuse_tail(5*MIB); return }
 if arg=="tail-overflow" { _reuse_tail(5*MIB+1); return }
 split=arg=="split"
 middle,tail=_seed(split)
 defer middle.close()
 defer tail.close()
 if split: assert(middle[0]==8)
 puts("seeded")
 if !split: _reuse(&tail,5*MIB,4*MIB)
 _reuse(&tail,8*MIB,7*MIB)
 puts("reused")
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "heap_pressure.qq"
        source.write_text(SOURCE, encoding="utf-8")
        for name, binary, flags, oom in (
            ("Stage 0", args.qqc, [], b"code 0x12"),
            ("Selfhost", args.qq, [], b"trap 18 (oom)"),
            ("Selfhost strict", args.qq, ["--strict-borrows"], b"trap 18 (oom)"),
        ):
            cmd = [str(binary.resolve()), "run", "-t", "interp", *flags, str(source)]
            positive = subprocess.run(cmd, cwd=ROOT, env=settings, capture_output=True, timeout=30)
            assert (positive.returncode, positive.stdout, positive.stderr) == (0, b"seeded\nreused\n", b""), (name, positive)
            split = subprocess.run([*cmd, "--", "split"], cwd=ROOT, env=settings, capture_output=True, timeout=30)
            assert split.returncode == 1 and split.stdout == b"seeded\n" and oom in split.stderr, (name, split)
            tail = subprocess.run([*cmd, "--", "tail"], cwd=ROOT, env=settings, capture_output=True, timeout=30)
            assert (tail.returncode, tail.stdout, tail.stderr) == (0, b"seeded\nfirst live\ntail live\n", b""), (name, tail)
            overflow = subprocess.run([*cmd, "--", "tail-overflow"], cwd=ROOT, env=settings, capture_output=True, timeout=30)
            assert overflow.returncode == 1 and overflow.stdout == b"seeded\nfirst live\n" and oom in overflow.stderr, (name, overflow)
            for mode in ("frontier", "frontier-single"):
                case = subprocess.run([*cmd, "--", mode], cwd=ROOT, env=settings, capture_output=True, timeout=30)
                assert (case.returncode, case.stdout, case.stderr) == (0, b"frontier seeded\nfrontier reused\n", b""), (name, mode, case)
            guard = subprocess.run([*cmd, "--", "frontier-guard"], cwd=ROOT, env=settings, capture_output=True, timeout=30)
            assert guard.returncode == 1 and guard.stdout == b"frontier seeded\n" and oom in guard.stderr, (name, guard)
            grown = subprocess.run([*cmd, "--", "realloc-frontier"], cwd=ROOT, env=settings, capture_output=True, timeout=30)
            assert (grown.returncode, grown.stdout, grown.stderr) == (0, b"growth seeded\nfrontier grown\n", b""), (name, grown)
            blocked = subprocess.run([*cmd, "--", "realloc-guard"], cwd=ROOT, env=settings, capture_output=True, timeout=30)
            assert blocked.returncode == 1 and blocked.stdout == b"growth seeded\n" and oom in blocked.stderr, (name, blocked)
            print(f"PASS {name} adjacent, split, retained and frontier heap ranges")


if __name__ == "__main__":
    main()
