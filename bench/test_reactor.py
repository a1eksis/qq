#!/usr/bin/env python3
"""Check descriptor handling and signal wakeups on direct Linux targets."""

import argparse
from pathlib import Path
import signal
import subprocess
import tempfile

from direct_linux import ROOT, TARGETS, programs, started

SIGNALS = ("reactor_signal", "reactor_signal_fallback")
DESCRIPTORS = ("poll_fd_width_linux", "reactor_del_linux", "reactor_batches_linux")


def interrupt(command):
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
        cases = SIGNALS + DESCRIPTORS
        for command in programs(args.qq.resolve(), Path(temp), cases, args.targets, a64_cpu="cortex-a53"):
            if Path(command[-1]).name in SIGNALS:
                interrupt(command)
            else:
                subprocess.run(command, cwd=ROOT, check=True, timeout=5)
    print(f"PASS poll and reactor tests on {len(args.targets)} targets")


if __name__ == "__main__":
    main()
