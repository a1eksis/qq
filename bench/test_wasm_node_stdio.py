#!/usr/bin/env python3
"""Exercise Node-backed Wasm writes on ordinary, closed and capacity-limited descriptors."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from time import monotonic


ROOT = Path(__file__).resolve().parents[1]
SOURCE = r"""
import std/io
import std/os
import std/str

main() int uses io alloc:
 mode=arg(1)
 if mode=="zero":
  n=trust { write_fd(1,"".ptr,0) }
  return if n==0: 0 else: 39
 if mode=="stderr":
  return if io.write_all_fd(2,"ping"): 0 else: 23
 if mode=="print":
  puts("ping")
  eputs("pong")
  return 7
 if mode=="trap": assert(false)
 if mode=="short":
  s=arg(2)
  n=io.write_stdout_bytes(s) !write: return 23
  more=io.write_stdout_bytes("!") !write: 0
  eputs("ready")
  return if n==s.len/2 && more==0: 37 else: 38
 if mode=="order":
  use line=str.buf_with_cap(128*1024)
  for _..8192: line.push("0123456789abcdef")
  puts(line.as_str())
  io.write_stdout("raw\0tail") !write: return 23
  print_u(42)
  print_i(-17)
  print_f(-0.0)
  eputs("before")
  if !io.write_all_fd(2,"middle\0"): return 24
  eputs("after")
  if os.exec([arg(2),"-c","__import__('os').write(1,b'child\\n')"])!=0: return 25
  puts("end")
  return 0
 io.write_stdout("ping") !write: return 23
 0
"""


def run(cmd, mode, *args, stdout=subprocess.PIPE, stderr=subprocess.PIPE):
    return subprocess.run([*cmd, mode, *args], timeout=30,
                          stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)


def check_broken(cmd, sink):
    out = run(cmd, "stdout", stdout=sink)
    err = run(cmd, "stderr", stderr=sink)
    empty = run(cmd, "zero", stdout=sink)
    printed = run(cmd, "print", stdout=sink, stderr=sink)
    trapped = run(cmd, "trap", stdout=sink, stderr=sink)
    assert (out.returncode, out.stderr) == (23, b""), out
    assert (err.returncode, err.stdout) == (23, b""), err
    assert (empty.returncode, empty.stderr) == (0, b""), empty
    assert printed.returncode == 7, printed
    assert trapped.returncode == 1, trapped


def check_short(cmd):
    import fcntl
    import select

    reader, writer = os.pipe()
    with os.fdopen(reader, "rb") as src, os.fdopen(writer, "wb") as dst:
        cap = fcntl.fcntl(writer, fcntl.F_SETPIPE_SZ, 4096)
        os.set_blocking(writer, False)
        with subprocess.Popen([*cmd, "short", "x" * (2 * cap)], stdin=subprocess.DEVNULL,
                              stdout=dst, stderr=subprocess.PIPE) as child:
            dst.close()
            try:
                readable, _, _ = select.select([child.stderr], [], [], 30)
                assert readable and child.stderr.readline() == b"ready\n", cmd
                deadline = monotonic() + 30
                result = bytearray()
                while True:
                    readable, _, _ = select.select([src], [], [], max(0, deadline - monotonic()))
                    assert readable, cmd
                    part = os.read(reader, cap)
                    if not part:
                        break
                    result.extend(part)
                    assert len(result) <= cap, len(result)
                assert result == b"x" * cap, result
                assert child.wait(timeout=30) == 37, cmd
                assert child.stderr.read() == b"", cmd
            finally:
                if child.poll() is None:
                    child.kill()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = ap.parse_args()
    os.environ["QQ_STD"] = str(ROOT / "std")
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / "stdio.qq"
        source.write_text(SOURCE, encoding="utf-8")
        cmd = [args.qq.resolve(), "run", "-t", "wasm32", "--release", "--strict-borrows", source, "--"]
        reader, writer = os.pipe()
        os.close(reader)
        with os.fdopen(writer, "wb") as closed:
            check_broken(cmd, closed)
        print("PASS closed stdout and stderr")

        ordered = run(cmd, "order", sys.executable)
        expected = b"0123456789abcdef" * 8192 + b"\nraw\0tail42\n-17\n-0\nchild\nend\n"
        assert (ordered.returncode, ordered.stdout, ordered.stderr) == (0, expected, b"before\nmiddle\0after\n"), (
            ordered.returncode, len(ordered.stdout), ordered.stdout[-80:], ordered.stderr)
        print("PASS exact line, raw, numeric and child output order")

        if sys.platform == "linux":
            with open("/dev/full", "wb") as full:
                check_broken(cmd, full)
            print("PASS full output device")
            check_short(cmd)
            print("PASS short write and full nonblocking pipe")


if __name__ == "__main__":
    main()
