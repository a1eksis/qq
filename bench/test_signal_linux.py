#!/usr/bin/env python3
"""Exercise direct Linux signal installation, poll wakeups and interrupted sleep."""
import argparse
import platform
import shlex
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from direct_linux import programs, started

CASES = ("signal_linux", "signal_waiters_linux", "signal_accept_linux", "signal_sleep_linux")


def check_sleep(command):
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        sleep_syscalls = {"35", "230"}
    elif machine in ("aarch64", "arm64", "riscv64"):
        sleep_syscalls = {"101", "115"}
    else:
        raise RuntimeError(f"unknown Linux sleep syscall numbers for {machine}")
    with started(command) as proc:
        # READY precedes nanosleep. Confirm the syscall is in flight before signaling.
        syscall = Path(f"/proc/{proc.pid}/syscall")
        deadline = time.monotonic() + 2
        while proc.poll() is None and time.monotonic() < deadline:
            if syscall.read_text().partition(" ")[0] in sleep_syscalls:
                proc.send_signal(signal.SIGTERM)
                return proc.wait(timeout=5)
            time.sleep(0.002)
        raise RuntimeError("child never entered a sleep syscall")


def check(commands) -> int:
    for command in commands:
        executable = command[-1]
        name = Path(executable).stem
        if name.startswith("signal_sleep"):
            try:
                status = check_sleep(command)
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                print(f"{executable}: interrupted sleep failed: {error}", file=sys.stderr)
                return 1
            if status != 0:
                print(f"{executable}: interrupted sleep returned {status}", file=sys.stderr)
                return 1
            print(f"{executable}: sleep preserved its duration across signals")
            continue
        is_accept = name.startswith("signal_accept")
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            try:
                with started(command, stdin=subprocess.PIPE) as proc:
                    proc.stdin.write(b"x")
                    proc.stdin.flush()
                    proc.send_signal(sig)
                    status = proc.wait(timeout=5)
            except (RuntimeError, subprocess.TimeoutExpired) as error:
                print(f"{executable}: signal {sig} failed: {error}", file=sys.stderr)
                return 1
            expected = 0 if is_accept else sig
            if status != expected:
                print(f"{executable}: signal {sig} returned {status}, expected {expected}", file=sys.stderr)
                return 1
        case = "concurrent accept" if is_accept else "poll"
        print(f"{executable}: ready-fd {case} wake passed for INT, TERM, HUP")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, help="build and run all direct Linux fixtures")
    parser.add_argument("commands", nargs="*", help="prebuilt executables with optional runner prefixes")
    args = parser.parse_args()
    if bool(args.qq) == bool(args.commands):
        parser.error("provide --qq or prebuilt executables")
    if args.commands:
        return check(map(shlex.split, args.commands))
    with tempfile.TemporaryDirectory(prefix="qq-signal-linux-") as directory:
        return check(programs(args.qq.resolve(), Path(directory), CASES))


if __name__ == "__main__":
    raise SystemExit(main())
