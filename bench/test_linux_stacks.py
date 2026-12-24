#!/usr/bin/env python3
"""Inspect live Linux worker stacks on the host or under QEMU user mode."""

import argparse
import os
from pathlib import Path
import select
import shutil
import struct
import subprocess
import sys
import tempfile

if __package__:
    from .direct_host import direct_runner
else:
    from direct_host import direct_runner

ROOT = Path(__file__).resolve().parents[1]
KIB = 1024
GUARD = 64 * KIB
STACK = 2048 * KIB
PROGRAM = """import std/sync
_pause(tag str) uses io:
 io.print(tag)
 ack byte[1]
 _=io.read_stdin_bytes(ack[..]) !read { return }

struct Pad: data byte[524288]

_worker(seed uint) uses io:
 // Grow the frame with a late temporary but skip its zero initialization at run time.
 if seed==0: print_u(Pad{}.data[seed] as uint)
 _pause("w")

main() int uses io mem sync alloc:
 t=sync.spawn(_worker,42) !thread { return 1 }
 if t.join()!=0: return 2
 _pause("j")
 0
"""


def mappings(proc):
    for line in (proc / "maps").read_text().splitlines():
        region, perms, *_ = line.split()
        lo, hi = (int(x, 16) for x in region.split("-"))
        yield lo, hi, perms


def guarded_stacks(proc):
    guard_end = None
    for lo, hi, perms in mappings(proc):
        if lo == guard_end and perms == "rw-p" and hi - lo >= STACK:
            yield lo
        guard_end = hi if perms == "---p" and hi - lo >= GUARD else None


def probed(proc, base):
    # Sample the middle of the frame, clear of the TCB, spills and nested calls.
    # Bit 63 indicates a present mapping, including the shared zero page.
    page = os.sysconf("SC_PAGESIZE")
    count = 320 * KIB // page
    try:
        with (proc / "pagemap").open("rb") as f:
            f.seek((base + STACK - 384 * KIB) // page * 8)
            entries = struct.unpack(f"={count}Q", f.read(count * 8))
    except (PermissionError, FileNotFoundError):
        return None
    return sum(e >> 63 for e in entries), count


def wait_for(child, tag):
    if not select.select([child.stdout], [], [], 10)[0] or child.stdout.read(1) != tag:
        raise AssertionError(f"{child.args} did not report {tag}")


def check(cmd):
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as child:
        try:
            proc = Path(f"/proc/{child.pid}")
            wait_for(child, b"w")
            active = {base: probed(proc, base) for base in guarded_stacks(proc)}
            child.stdin.write(b"1")
            wait_for(child, b"j")
            # Check that both guard and stack were unmapped, even if a larger VMA split.
            after = list(mappings(proc))
            gone = [pages for base, pages in active.items()
                    if all(hi <= base - GUARD or lo >= base + STACK for lo, hi, _ in after)]
            assert len(gone) == 1, f"{cmd} expected one guarded stack released on join"
            pages = gone[0]
            if pages is None:
                print("SKIP page presence check, pagemap unavailable")
            else:
                assert pages[0] == pages[1], f"{cmd} touched {pages[0]} of {pages[1]} interior pages"
            child.stdin.write(b"2")
            if child.wait(timeout=10):
                raise AssertionError(f"{cmd} exited with {child.returncode}")
        finally:
            if child.poll() is None:
                child.kill()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    if sys.platform != "linux" or not Path("/proc/self/maps").exists():
        print("SKIP Linux procfs required")
        return
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "worker.qq"
        src.write_text(PROGRAM)
        for target in ("x86_64-linux", "aarch64-linux", "riscv64-linux"):
            runner = direct_runner(target, ROOT)
            if target == "x86_64-linux" and runner != ():
                qemu = shutil.which("qemu-x86_64") or shutil.which("qemu-x86_64-static")
                runner = (qemu,) if qemu else None
            if runner is None:
                print("SKIP no runner for", target)
                continue
            exe = Path(tmp) / target
            for flags in ([], ["--release"]):
                subprocess.run([args.qq.resolve(), "build", *flags, "--verify-output", "-t", target,
                                "-o", exe, src], env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                               check=True, timeout=60)
                check([*runner, exe])
            print("PASS", target, "guard, probes and join in debug and release")


if __name__ == "__main__":
    main()
