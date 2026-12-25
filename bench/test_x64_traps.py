#!/usr/bin/env python3
"""Check control-byte sanitization in x86-64 debug trap labels."""

import argparse
import os
import subprocess
import tempfile
from pathlib import Path

from direct_host import direct_runner

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-linux"
SOURCE_NAME = "".join(chr(byte) for byte in range(1, 32)) + "\x7f.qq"
SAFE_NAME = "?" * 32 + ".qq"


def run(qq, command, cwd=ROOT):
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    return subprocess.run([qq, *command], cwd=cwd, env=env, capture_output=True, text=True)


def build(qq, source, exe):
    result = run(
        qq,
        ["build", "--release", "-g", "-t", TARGET, "--verify-output", "-o", str(exe), str(source)],
    )
    assert result.returncode == 0, repr(result.stderr)


def run_case(qq, runner, td, suffix):
    source = td / SOURCE_NAME
    exe = td / f"trap-{suffix}"
    source.write_text("inner() int:\n assert(false)\nmain() int:\n inner()\n", encoding="utf-8")
    build(qq, source, exe)
    return subprocess.run([*runner, str(exe)], cwd=ROOT, capture_output=True, text=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--old-qq", type=Path)
    args = parser.parse_args()
    if os.name != "posix":
        print("SKIP x86-64 trap labels require POSIX control-byte filenames")
        return
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        print("SKIP x86-64 trap labels require x86-64 Linux or qemu-x86_64")
        return
    with tempfile.TemporaryDirectory(prefix="qq_x64_traps_") as temp:
        td = Path(temp)
        candidate = run_case(str(args.qq.resolve()), runner, td, "candidate")
        expected = (
            f"qq trap 0x01 (assert)\n"
            f"  in inner ({SAFE_NAME}:2)\n"
            f"  in main ({SAFE_NAME}:4)\n"
        )
        assert (candidate.returncode, candidate.stdout, candidate.stderr) == (1, "", expected), repr(candidate.stderr)
        assert "\x1b" not in candidate.stderr and "\x7f" not in candidate.stderr, repr(candidate.stderr)
        if args.old_qq is not None:
            old = run_case(str(args.old_qq.resolve()), runner, td, "old")
            assert old.returncode == 1 and "\x01" in old.stderr, repr(old.stderr)
        print("PASS x86-64 trap labels sanitize C0 and DEL bytes in all frames")


if __name__ == "__main__":
    main()
