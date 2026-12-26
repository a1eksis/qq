#!/usr/bin/env python3
"""Check that inlined AArch64 methods preserve the receiver across argument evaluation."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from direct_host import direct_runner

ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-linux"
CASES = (
    ("small", """import std/io

mut tally uint = 0
struct Meter: mark uint

Meter.marked(v uint) uint: 10*mark+v

state_step(k uint) uint uses state:
 tally += k
 if k > 1: tally *= 3
 tally

inline_rebind(old, next *Meter, change bool) uint uses state mem:
 m = old
 _ = state_step(m.mark)
 v = trust { m.marked(if change { m = next; 3 } else: 9) }
 assert(m.mark == if change: 8 else: 7)
 v

main() int uses alloc io state mem:
 old = Meter{mark=7}
 next = Meter{mark=8}
 io.println(f"{inline_rebind(&old, &next, true)},{inline_rebind(&old, &next, false)}")
 0
""", b'73,79\n'),
    ("wide", """import std/io

mut tally uint = 0
struct Meter: mark uint

Meter.set_wide(a, b, c, d, e uint):
 mark = a + b + c + d + e

state_step(k uint) uint uses state:
 tally += k
 if k > 1: tally *= 3
 tally

inline_wide_rebind(old, next *Meter, change bool) uint uses state mem:
 m = old
 _ = state_step(m.mark)
 trust { m.set_wide(if change { m = next; 1 } else: 2, 10, 20, 30, 40) }
 m.mark

main() int uses alloc io state mem:
 old = Meter{mark=7}
 next = Meter{mark=8}
 result = inline_wide_rebind(&old, &next, true)
 io.println(f"{old.mark},{next.mark},{result}")
 old.mark = 7; next.mark = 8
 result = inline_wide_rebind(&old, &next, false)
 io.println(f"{old.mark},{next.mark},{result}")
 0
""", b'101,8,8\n102,8,102\n'),
    ("cold", """import std/io

mut tally uint = 0
struct Meter: mark uint

slow(v uint) uses state: tally += v

Meter.set_cold(v uint) uses state:
 if v == 313: slow(v)
 mark = v

state_step(tmp *Meter, k uint) uses state:
 tmp.mark = k
 tally += k
 if k > 1: tally *= 3

inline_cold_rebind(old, next *Meter, change bool, n uint) uint uses state mem:
 m = old
 hold = Meter{mark=0}
 state_step(&hold, m.mark)
 for i..n:
  trust { m.set_cold(if change { m = next; 10+hold.mark+i } else: 20+hold.mark+i) }
 m.mark

main() int uses alloc io state mem:
 old = Meter{mark=7}
 next = Meter{mark=8}
 result = inline_cold_rebind(&old, &next, true, 1)
 io.println(f"{old.mark},{next.mark},{result}")
 old.mark = 7; next.mark = 8
 result = inline_cold_rebind(&old, &next, false, 1)
 io.println(f"{old.mark},{next.mark},{result}")
 0
""", b'17,8,8\n27,8,27\n'),
)


def check(qq, root):
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        raise RuntimeError("requires AArch64 Linux or qemu-aarch64")
    failures = []
    for label, source, expected in CASES:
        src = root / f"{label}.qq"
        src.write_text(source)
        for mode, flags in (("dev", ()), ("release", ("--release", "-O3", "-g"))):
            exe = root / f"{label}-{mode}"
            subprocess.run([qq, "build", *flags, "--verify-output", "-t", TARGET, "-o", exe, src],
                           check=True, timeout=30)
            run = subprocess.run([*runner, exe], capture_output=True, timeout=10)
            if run.returncode or run.stderr or run.stdout != expected:
                failures.append(f"{label} {mode} exit {run.returncode}, wanted {expected!r}, "
                                f"got {run.stdout!r} {run.stderr!r}")
    if failures:
        raise AssertionError("\n".join(failures))
    print("PASS AArch64 small, wide, and cold inline receivers")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_a64_receiver_") as temp:
        check(args.qq.resolve(), Path(temp))
