#!/usr/bin/env python3
"""Check descriptor handling, signal wakeups, and empty waits on Linux targets."""

import argparse
import platform
from pathlib import Path
import signal
import subprocess
import tempfile

from direct_linux import ROOT, TARGETS, programs, started

SIGNALS = ("reactor_signal", "reactor_signal_fallback")
DESCRIPTORS = (
    "poll_fd_width_linux",
    "reactor_del_linux",
    "reactor_batches_linux",
    "reactor_empty_wait_linux",
)


def interrupt(command):
    with started(command, cwd=ROOT, stderr=subprocess.PIPE) as proc:
        proc.send_signal(signal.SIGINT)
        stdout, stderr = proc.communicate(timeout=5)
        if (proc.returncode, stdout, stderr) != (0, b"2\n", b""):
            raise AssertionError((proc.args, proc.returncode, stdout, stderr))


def stage0_native_signals(compiler, directory):
    directory.mkdir()
    for case in SIGNALS:
        binary = directory / case
        subprocess.run(
            [compiler, "build", "--release", "-t", "native", "-o", binary,
             ROOT / "tests/qq" / f"{case}.qq"],
            cwd=ROOT, check=True, timeout=30,
        )
        interrupt([str(binary)])
    print("PASS Stage 0 native reactor signal tests")


def stage0_native_empty_wait(compiler, directory):
    if platform.system() != "Linux":
        print("SKIP Stage 0 native empty-poller wait outside Linux")
        return
    directory.mkdir()
    binary = directory / "reactor_empty_wait_linux"
    subprocess.run(
        [compiler, "build", "--release", "-t", "native", "-o", binary,
         ROOT / "tests/qq/reactor_empty_wait_linux.qq"],
        cwd=ROOT, check=True, timeout=30,
    )
    subprocess.run([str(binary)], cwd=ROOT, check=True, timeout=5)
    print("PASS Stage 0 native Linux empty-poller timeout")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, required=True)
    parser.add_argument("--stage0-native-qqc", type=Path,
                        help="also run empty-wait and signal fixtures via Stage 0 native C11")
    parser.add_argument("--targets", nargs="+", choices=TARGETS, default=TARGETS)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_reactor_") as temp:
        cases = SIGNALS + DESCRIPTORS
        for command in programs(args.qq.resolve(), Path(temp), cases, args.targets, a64_cpu="cortex-a53"):
            if Path(command[-1]).name in SIGNALS:
                interrupt(command)
            else:
                subprocess.run(command, cwd=ROOT, check=True, timeout=5)
        if args.stage0_native_qqc:
            stage0_native_signals(str(args.stage0_native_qqc.resolve()), Path(temp) / "stage0-native")
            stage0_native_empty_wait(str(args.stage0_native_qqc.resolve()),
                                     Path(temp) / "stage0-native-empty-wait")
    print(f"PASS poll and reactor tests on {len(args.targets)} targets")


if __name__ == "__main__":
    main()
