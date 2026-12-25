#!/usr/bin/env python3
"""Exercise persistent readiness, timer polling and process signal wakeups."""

import argparse
from pathlib import Path
import signal
import subprocess
import tempfile

from direct_linux import ROOT, TARGETS, programs, started

CASES = ("reactor_signal", "reactor_signal_fallback")


def run(command):
    with started(command, cwd=ROOT, stderr=subprocess.PIPE) as proc:
        proc.send_signal(signal.SIGINT)
        stdout, stderr = proc.communicate(timeout=5)
        if (proc.returncode, stdout, stderr) != (0, b"2\n", b""):
            raise AssertionError((proc.args, proc.returncode, stdout, stderr))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, required=True)
    parser.add_argument("--targets", nargs="+", choices=TARGETS, default=TARGETS)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_reactor_") as temp:
        for target in args.targets:
            for command in programs(args.qq.resolve(), Path(temp), CASES, (target,), a64_cpu="cortex-a53"):
                run(command)
            print(f"{target} signal interrupted both reactor paths")
    print(f"PASS reactor signal tests on {len(args.targets)} targets")


if __name__ == "__main__":
    main()
