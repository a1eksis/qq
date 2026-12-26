#!/usr/bin/env python3
"""Replay the private slot operations on every subslice of seven distinct owners."""
import argparse
from pathlib import Path
import re
import shutil
import tempfile

from direct_host import direct_runner
from seed_fixture import ROOT, seed_copy
from torture_output import diff_lines, run_cmd, std_path

SOURCE = """import std/vec
import _core_unsafe as slot
const WIDTH=7
mut drops uint[WIDTH]
struct Owner: id byte, data byte[32]
Owner.close() uses state: drops[id]++
struct Zero:

mark(i,j uint) byte: (i*37+j*13+11) as byte

emit(s const []Owner) uses io state:
 value=1
 for i..WIDTH:
  id=s[i].id as uint
  assert(id<WIDTH&&drops[i]==0)
  for j..32: assert(s[i].data[j]==mark(id,j))
  value=value*10+id
 print_u(value)

main() uses io alloc mem panic state:
 z Zero[3]
 if args_len()>1:
  x=[10,20,30]
  if arg(1)=="left": slot.swap_at(x,3,0)
  elif arg(1)=="right": slot.swap_at(x,0,3)
  elif arg(1)=="equal": slot.swap_at(x,3,3)
  elif arg(1)=="empty": slot.swap_at(x[..0],0,0)
  elif arg(1)=="zero": slot.swap_at(z,0,3)
  return
 slot.swap_at(z,0,2)
 slot.rotate_right(z)
 slot.reverse(z)
 assert(Owner.size==33&&Zero.size==0)
 v=vec.with_cap<Owner>(WIDTH)
 for i..WIDTH:
  x=Owner{id=i as byte}
  for j..32: x.data[j]=mark(i,j)
  v.push(x)
 for lo..WIDTH+1:
  for n..WIDTH-lo+1:
   hi=lo+n
   for i..n:
    for j..n:
     slot.swap_at(v[lo..hi],i,j)
     emit(v[..])
   slot.rotate_right(v[lo..hi])
   emit(v[..])
   slot.reverse(v[lo..hi])
   emit(v[..])
 v.close()
 for i..WIDTH: assert(drops[i]==1)
 puts("closed")
"""
INVALID = ("left", "right", "equal", "empty", "zero")
BOUNDS = re.compile(r"qq(?:c \[interp\]: trapped with code| trap) (?:0x0?5|5)\b")


def model():
    owners = list("0123456")
    for lo in range(len(owners) + 1):
        for hi in range(lo, len(owners) + 1):
            for i in range(lo, hi):
                for j in range(lo, hi):
                    owners[i], owners[j] = owners[j], owners[i]
                    yield "".join(owners)
            part = owners[lo:hi]
            owners[lo:hi] = part[-1:] + part[:-1]
            yield "".join(owners)
            owners[lo:hi] = reversed(owners[lo:hi])
            yield "".join(owners)


def replay(tmp, compiler, target, expected, strict=False):
    def run(cmd, bounds=False):
        rc, out, err, expired = run_cmd(list(map(str, cmd)), 60, tmp)
        if bounds:
            ok = rc == 1 and not out and BOUNDS.match(err)
        else:
            ok = rc == 0 and not err
        if expired or not ok:
            raise ValueError(f"{cmd} exit={rc} timeout={expired}\n{out}{err}")
        return out

    flags = ("--release", "--warn-leaks", "-t", target)
    if target == "interp":
        extra = ["--strict-borrows"] if strict else []
        program = [compiler, "run", *flags, *extra, "main.qq", "--"]
    else:
        exe = tmp / f"{compiler.name}-{target}"
        if run([compiler, "build", *flags, "-o", exe, "main.qq"]):
            raise ValueError(f"unexpected compiler output for {target}")
        program = [exe]
    out = run(program)
    if out != expected:
        raise ValueError("\n".join(diff_lines("model", str(program), expected, out)))
    for mode in INVALID:
        run([*program, mode], bounds=True)
    count = len(out.splitlines()) - 1
    print(f"PASS {compiler.name} {target} {count} permutations and {len(INVALID)} bounds traps")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    expected = "".join(f"1{state}\n" for state in model()) + "closed\n"
    with tempfile.TemporaryDirectory(prefix="qq_slots_") as work:
        tmp = Path(work)
        # Give the fixture package visibility without changing the source or its exports.
        shutil.copyfile(Path(std_path()) / "_core_unsafe.qq", tmp / "_core_unsafe.qq")
        (tmp / "main.qq").write_text(SOURCE, encoding="utf-8")
        seed, qq = seed_copy(tmp, args.qqc.resolve()), args.qq.resolve()
        for compiler in (seed, qq):
            replay(tmp, compiler, "interp", expected, strict=compiler == qq)
            replay(tmp, compiler, "native", expected)
        if direct_runner("x86_64-linux", ROOT) == ():
            replay(tmp, qq, "x86_64-linux", expected)


if __name__ == "__main__":
    main()
