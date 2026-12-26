#!/usr/bin/env python3
"""Check source basenames and control bytes in Linux direct trap labels."""

import argparse
import os
import subprocess
import tempfile
from pathlib import Path

from direct_host import direct_runner

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ("x86_64-linux", "aarch64-linux", "riscv64-linux")
SOURCE_NAME = "".join(chr(byte) for byte in range(1, 32)) + "\x7f.qq"
SAFE_NAME = "?" * 32 + ".qq"
BACKSLASH_NAME = r"left\right.qq"


def run(qq, command, cwd=ROOT):
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    return subprocess.run([qq, *command], cwd=cwd, env=env, capture_output=True, text=True)


def build(qq, source, exe, target):
    result = run(
        qq,
        ["build", "--release", "-g", "-t", target, "--verify-output", "-o", str(exe), str(source)],
    )
    assert result.returncode == 0, repr(result.stderr)


def run_case(qq, runner, td, target, name):
    source = td / name
    exe = td / f"trap-{target}"
    source.write_text("inner() int:\n assert(false)\nmain() int:\n inner()\n", encoding="utf-8")
    build(qq, source, exe, target)
    return subprocess.run([*runner, str(exe)], cwd=ROOT, capture_output=True, text=True)


def check_labels(qq, runner, td, target):
    for name, label in ((SOURCE_NAME, SAFE_NAME), (BACKSLASH_NAME, BACKSLASH_NAME)):
        result = run_case(qq, runner, td, target, name)
        expected = (
            f"qq trap 0x01 (assert)\n"
            f"  in inner ({label}:2)\n"
            f"  in main ({label}:4)\n"
        )
        assert (result.returncode, result.stdout, result.stderr) == (1, "", expected), (target, repr(result.stderr))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--old-qq", type=Path)
    args = parser.parse_args()
    if os.name != "posix":
        print("SKIP direct trap labels require POSIX control-byte filenames")
        return
    with tempfile.TemporaryDirectory(prefix="qq_x64_traps_") as temp:
        td = Path(temp)
        for target in TARGETS:
            runner = direct_runner(target, ROOT)
            if runner is None:
                print(f"SKIP {target} trap labels require a direct runner")
                continue
            check_labels(str(args.qq.resolve()), runner, td, target)
            if args.old_qq is not None and target == TARGETS[0]:
                old = run_case(str(args.old_qq.resolve()), runner, td, target, SOURCE_NAME)
                assert old.returncode == 1 and "\x01" in old.stderr, repr(old.stderr)
            print(f"PASS {target} trap labels preserve POSIX basenames and sanitize C0 and DEL bytes")


if __name__ == "__main__":
    main()
