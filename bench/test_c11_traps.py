#!/usr/bin/env python3
"""Check symbolized C11 traps, including optimized code and worker thread boundaries."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

MULTI = """inner(xs const []uint, i uint) uint:
 assert(i != 2)
 if i == 3: return at(xs, i) + 1
 xs[i]
outer(xs const []uint, i uint) uint:
 inner(
  xs, i) + 1
main() uses io:
 a = [11, 22, 33]
 n = args_len()
 if n == 1:
  print_u(outer(
   a, 0xffff_ffff_ffff_ffff))
 else: print_u(outer(a, n))
at(xs const []uint, i uint) uint: xs[i]
"""

# A successful return and an error return must both pop first's frame.
SLICE = """first(n uint) uint!odd:
 n % 2 == 0 else odd
 n
probe(xs const []uint, i uint) uint uses panic:
 n=first(i) !odd: i
 if n==1: return xs[2..n].len
 if n==2: return xs[0..n+4].len
 if n==3: return (100 /
  (n-3))
 trap()
 0
main() uses io panic:
 a=[1,2,3]
 print_u(probe(a,args_len()))
"""

STORE = """count(p *uint) uint:
 old=*p
 *p=old+1
 old
main() uses io:
 x=[1,2,3]
 n=args_len()
 x[count(&n)]=42
 print_u(n)
 print_u(x[1])
"""

INIT = """init(x uint) uint:
 assert(x == 4)
 x
mut value uint = init(3)
main() uses io state: print_u(value)
"""

CLEANUP = """struct Item: a uint
Item.close():
 assert(a == 99)
consume(n uint) uint:
 m = Item{n}
 m.a + 7
dispatch(f fn(uint) uint, n uint) uint: f(n)
main() uses io:
 print_u(dispatch(consume,args_len()))
"""

RECURSION = """boom(n uint) uint:
 if n==0: assert(false)
 boom(n-1)+1
main() uint: boom(80)
"""

WORKER = """worker(n uint):
 if n==0: assert(false)
main() uses mem sync:
 h=thread_spawn(worker,0)
 _=thread_join(h)
"""


def run(*args):
    return subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=60)


def build(qq, root, name, source, *flags, target="native"):
    src = root / f"{name}.qq"
    src.write_text(source, encoding="utf-8")
    out = root / (name + (".c" if target == "c11" else ".exe"))
    r = run(qq, "build", "-t", target, *flags, "-o", out, src)
    assert r.returncode == 0, (r.args, r.stderr)
    return out


def expect(exe, argc, expected):
    result = run(exe, *(["x"] * (argc - 1)))
    assert (result.returncode, result.stdout, result.stderr) == (1, "", expected), result


def multi(exe):
    outer = "  in outer (multi.qq:6)\n"
    inner = outer + "  in main (multi.qq:14)\n"
    expect(exe, 1, "qq trap 0x05 (bounds)\n  index 18446744073709551615 >= len 3\n"
           "  in inner (multi.qq:4)\n" + outer + "  in main (multi.qq:12)\n")
    expect(exe, 2, "qq trap 0x01 (assert)\n  in inner (multi.qq:2)\n" + inner)
    expect(exe, 3, "qq trap 0x05 (bounds)\n  index 3 >= len 3\n"
           "  in at (multi.qq:15)\n  in inner (multi.qq:3)\n" + inner)


def labels(qq, root):
    if os.name != "posix":
        return
    name = "fr\u00e9me\t\u0080\u0085\u009f\u00a0\u0405\x7f"
    safe = "fr\u00e9me????\u00a0\u0405?.qq"
    source = "inner() int:\n assert(false)\n 0\nmain() int: inner()\n"
    exe = build(qq, root, name, source, "--release", "-g")
    expect(exe, 1, f"qq trap 0x01 (assert)\n  in inner ({safe}:2)\n  in main ({safe}:4)\n")


def posix_backslash_label(qq, root):
    if os.name != "posix":
        return
    name = r"left\right"
    exe = build(qq, root, name, MULTI, "--release", "-g")
    expect(exe, 2, f"qq trap 0x01 (assert)\n  in inner ({name}.qq:2)\n"
           f"  in outer ({name}.qq:6)\n  in main ({name}.qq:14)\n")


def suite(qq, root):
    expect(build(qq, root, "multi", MULTI), 1, "qq trap 0x5\n")
    c = build(qq, root, "multi", MULTI, "--debug", target="c11")
    exe = root / "c11.exe"
    cc = shutil.which("clang") or "cc"
    r = run(cc, "-std=c11", "-O0", c, "-o", exe)
    assert r.returncode == 0, r.stderr
    multi(exe)
    multi(build(qq, root, "multi", MULTI, "--release", "-g"))
    labels(qq, root)

    exe = build(qq, root, "slice", SLICE, "--release", "-g")
    for n, (line, reason) in enumerate((
        (6, "0x05 (bounds)\n  lo 2 > hi 1"),
        (7, "0x05 (bounds)\n  hi 6 > len 3"),
        (8, "0x10 (div0)"),
        (10, "0x04 (trap)"),
    ), 1):
        expect(exe, n, f"qq trap {reason}\n  in probe (slice.qq:{line})\n  in main (slice.qq:14)\n")

    exe = build(qq, root, "store", STORE, "-g")
    r = run(exe)
    assert (r.returncode, r.stdout, r.stderr) == (0, "2\n42\n", ""), r
    expect(exe, 3, "qq trap 0x05 (bounds)\n  index 3 >= len 3\n  in main (store.qq:8)\n")

    exe = build(qq, root, "fstore", INIT, "-g")
    expect(exe, 1, "qq trap 0x01 (assert)\n  in init (fstore.qq:2)\n  in <init> (fstore.qq:4)\n")
    exe = build(qq, root, "inspect", CLEANUP, "-g", "--release")
    expect(exe, 1, "qq trap 0x01 (assert)\n  in Item.close (inspect.qq:3)\n"
           "  in consume (inspect.qq:6)\n  in dispatch (inspect.qq:7)\n  in main (inspect.qq:9)\n")

    exe = build(qq, root, "rec", RECURSION, "-g", "--release")
    expect(exe, 1, "qq trap 0x01 (assert)\n  in boom (rec.qq:2)\n"
           + "  in boom (rec.qq:3)\n" * 63 + "  ... (stack truncated)\n")
    exe = build(qq, root, "worker", WORKER, "--debug")
    expect(exe, 1, "qq trap 0x01 (assert)\n  in worker (worker.qq:2)\n")
    posix_backslash_label(qq, root)
    print(f"PASS {qq} C11 trap diagnostics")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_c11_traps_") as td:
        suite(args.qq.resolve(), Path(td))
        if args.selfhost:
            suite(args.selfhost.resolve(), Path(td))


if __name__ == "__main__":
    main()
