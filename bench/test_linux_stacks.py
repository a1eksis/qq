#!/usr/bin/env python3
"""Inspect live Linux worker stacks on the host or under QEMU user mode."""

import argparse
import os
from pathlib import Path
import re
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
PROBE_PROGRAM = """struct Pad4064: data byte[4064]
struct Pad4080: data byte[4080]
struct Pad5000: data byte[5000]
struct Pad8128: data byte[8128]

probe_4064(seed uint) uint:
 if seed == 0: return Pad4064{}.data[seed] as uint
 seed

probe_4080(seed uint) uint:
 if seed == 0: return Pad4080{}.data[seed] as uint
 seed

probe_5000(seed uint) uint:
 if seed == 0: return Pad5000{}.data[seed] as uint
 seed

probe_8128(seed uint) uint:
 if seed == 0: return Pad8128{}.data[seed] as uint
 seed

main() int:
 _ = probe_4064(1)
 _ = probe_4080(1)
 _ = probe_5000(1)
 _ = probe_8128(1)
 0
"""
NEAR_GUARD_PROGRAM = """import std/sync

_pause(tag str) uses io:
 io.print(tag)
 ack byte[1]
 _ = io.read_stdin_bytes(ack[..]) !read { return }

struct Pad: data byte[2088960]
struct Edge: data byte[5000]

_probe_edge(seed uint) uint:
 if seed == 0: return Edge{}.data[seed] as uint
 seed

_worker(seed uint) uses io:
 if seed == 0: print_u(Pad{}.data[seed] as uint)
 v = _probe_edge(0)
 print_u(v)
 _pause("w")

main() int uses io mem sync alloc:
 t = sync.spawn(_worker,42) !thread { return 1 }
 if t.join() != 0: return 2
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


def wait_tag(child, tag):
    seen = bytearray()
    while tag not in bytes(seen):
        if not select.select([child.stdout], [], [], 10)[0]:
            raise AssertionError(f"{child.args} did not report {tag!r}")
        value = child.stdout.read(1)
        if not value:
            raise AssertionError(f"{child.args} exited before {tag!r}")
        seen.extend(value)


def probed_bottom(proc, base):
    page = os.sysconf("SC_PAGESIZE")
    count = 4
    try:
        with (proc / "pagemap").open("rb") as f:
            f.seek(base // page * 8)
            entries = struct.unpack(f"={count}Q", f.read(count * 8))
    except (PermissionError, FileNotFoundError):
        return None
    return sum(e >> 63 for e in entries), count


def check_near_guard(cmd):
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as child:
        try:
            wait_tag(child, b"w")
            proc = Path(f"/proc/{child.pid}")
            active = list(guarded_stacks(proc))
            assert len(active) == 1, f"{cmd} expected one guarded stack"
            pages = probed_bottom(proc, active[0])
            if pages is None:
                print("SKIP bottom-page presence check, pagemap unavailable")
            else:
                assert pages[0] > 0, f"{cmd} did not touch the stack page next to the guard"
            child.stdin.write(b"1")
            wait_tag(child, b"j")
            after = list(mappings(proc))
            gone = [base for base in active
                    if all(hi <= base - GUARD or lo >= base + STACK for lo, hi, _ in after)]
            assert len(gone) == 1, f"{cmd} expected the guarded stack released on join"
            child.stdin.write(b"2")
            if child.wait(timeout=10):
                raise AssertionError(f"{cmd} exited with {child.returncode}")
        finally:
            if child.poll() is None:
                child.kill()


def check_probe_shape(binary, target, symbol):
    llvm_tools = ("llvm-objdump", "llvm-objdump-20", "llvm-objdump-19", "llvm-objdump-18", "llvm-objdump-17")
    tools = {
        "aarch64-linux": ("aarch64-linux-gnu-objdump", *llvm_tools, "objdump"),
        "riscv64-linux": ("riscv64-linux-gnu-objdump", *llvm_tools, "objdump"),
    }
    tool = next((shutil.which(name) for name in tools[target] if shutil.which(name)), None)
    if tool is None:
        raise AssertionError("stack probe shape check requires objdump")
    option = "--disassemble-symbols" if Path(tool).name.startswith("llvm-objdump") else "--disassemble"
    text = subprocess.check_output([tool, "-d", f"{option}={symbol}", str(binary)], text=True)
    if target == "aarch64-linux":
        if symbol == "probe_4064":
            target_probe = re.search(r"ldr\s+xzr,\s*\[x16\]", text)
        else:
            assert re.search(r"cmp\s+x15,\s*x16", text) and "b.hi" in text, text
            target_probe = re.search(r"ldr\s+xzr,\s*\[x15\]", text)
        frame = re.search(r"sub\s+sp,\s*sp,\s*x16", text)
        assert target_probe and frame and target_probe.start() < frame.start(), text
    elif target == "riscv64-linux":
        if symbol == "probe_4064":
            start = re.search(r"addi\s+t4,\s*sp,\s*(?:-0x800|-2048)", text)
            target_probe = re.search(r"ld\s+zero,\s*(?:-0x800|-2048)\(t4\)", text)
        else:
            guard = re.search(r"\bbgeu\b", text)
            loop_branch = re.search(r"\bbltu\b", text)
            target_probe = re.search(r"ld\s+zero,\s*(?:0x)?0\(t3\)", text)
            page_probe = re.search(r"ld\s+zero,\s*(?:0x)?0\(t4\)", text)
        frame = re.search(r"sub\s+sp,\s*sp,\s*t6", text)
        if symbol == "probe_4064":
            assert start and target_probe and frame and start.start() < target_probe.start() < frame.start(), text
        else:
            assert (
                guard and page_probe and loop_branch and target_probe and frame
                and guard.start() < page_probe.start() < loop_branch.start()
                < target_probe.start() < frame.start()
            ), text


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
            if target != "x86_64-linux":
                probe_src = Path(tmp) / "probe_shapes.qq"
                probe_src.write_text(PROBE_PROGRAM)
                probe = Path(tmp) / f"{target}-probe"
                subprocess.run([args.qq.resolve(), "build", "--release", "-g", "--verify-output",
                                "-t", target, "-o", probe, probe_src],
                               env=dict(os.environ, QQ_STD=str(ROOT / "std")), check=True, timeout=60)
                subprocess.run([*runner, probe], check=True, timeout=30)
                symbols = ("probe_5000", "probe_4064", "probe_4080", "probe_8128")
                for symbol in symbols:
                    check_probe_shape(probe, target, symbol)
                near_src = Path(tmp) / "near_guard.qq"
                near_src.write_text(NEAR_GUARD_PROGRAM)
                near = Path(tmp) / f"{target}-near-guard"
                subprocess.run([args.qq.resolve(), "build", "--release", "-g", "--verify-output",
                                "-t", target, "-o", near, near_src],
                               env=dict(os.environ, QQ_STD=str(ROOT / "std")), check=True, timeout=60)
                check_near_guard([*runner, near])
            print("PASS", target, "guard, probes and join in debug and release")


if __name__ == "__main__":
    main()
