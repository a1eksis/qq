#!/usr/bin/env python3
"""Exercise raw stdin in the Stage 0 interpreter CLI."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
ECHO = r"""
import std/io
import std/os

main() int uses io alloc:
 if args_len() > 1:
  first byte[1]
  n = io.read_stdin_bytes(first[..]) !read: return 7
  if n != 1 || first[0] != 97: return 8
  return os.exec([arg(1), "-c", "import sys\nsys.stdout.buffer.write(sys.stdin.buffer.read())"])
 use data = io.read_stdin() !read: return 7
 io.write_stdout(data.as_str()) !write: return 9
 0
"""
CAPTURE = """\
import std/io

test "captured stdin stays unavailable":
 data byte[1]
 n = io.read_stdin_bytes(data[..]) !read: 2
 assert(n == 2)
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    qqc = args.qqc.resolve()
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1")

    def invoke(*cmd, **kwargs):
        return subprocess.run([qqc, *cmd], env=settings, capture_output=True, timeout=30, **kwargs)

    with tempfile.TemporaryDirectory(prefix="qq_interp_stdin_") as td:
        echo = Path(td) / "stdin_echo.qq"
        echo.write_text(ECHO, encoding="utf-8")
        stream = b"\x00\xff\r\n" * 3100 + b"tail"
        for flags in ([], ["--release"]):
            run = ["run", "-t", "interp", *flags, echo, "--"]
            for data in (stream, b""):
                result = invoke(*run, input=data)
                assert (result.returncode, result.stdout, result.stderr) == (0, data, b""), result
            result = invoke(*run, sys.executable, input=b"abc\x00def")
            assert (result.returncode, result.stdout, result.stderr) == (0, b"bc\x00def", b""), result
            with (Path(td) / "write_only").open("wb") as stdin:
                result = invoke(*run, stdin=stdin)
                assert (result.returncode, result.stdout, result.stderr) == (7, b"", b""), result

        test = Path(td) / "stdin_capture.qq"
        test.write_text(CAPTURE, encoding="utf-8")
        with tempfile.TemporaryFile() as stdin:
            stdin.write(b"still here")
            stdin.seek(0)
            result = invoke("test", "-t", "interp", test, stdin=stdin)
            assert result.returncode == 0 and b"1 passed, 0 failed" in result.stdout, result
            assert stdin.tell() == 0

    print("PASS: binary stdin, EOF, read errors, inherited input and captured tests")


if __name__ == "__main__":
    main()
