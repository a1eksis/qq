#!/usr/bin/env python3
"""Exercise direct Linux signal installation and poll wakeups."""
import signal
import select
import shlex
import subprocess
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: test_signal_linux.py EXECUTABLE [EXECUTABLE ...]", file=sys.stderr)
        return 2
    for command_text in sys.argv[1:]:
        command = shlex.split(command_text)
        executable = command[-1]
        is_accept = Path(executable).stem.startswith("signal_accept")
        expected_exit = 0 if is_accept else None
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            ready, _, _ = select.select([proc.stdout], [], [], 5)
            line = proc.stdout.readline().strip() if ready else ""
            if line != "READY":
                proc.kill()
                proc.wait()
                print(f"{executable}: signal {sig} setup failed", file=sys.stderr)
                return 1
            proc.stdin.write("x")
            proc.stdin.flush()
            proc.send_signal(sig)
            try:
                status = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                print(f"{executable}: signal {sig} did not wake", file=sys.stderr)
                return 1
            expected = sig if expected_exit is None else expected_exit
            if status != expected:
                print(f"{executable}: signal {sig} returned {status}, expected {expected}", file=sys.stderr)
                return 1
        case = "concurrent accept" if is_accept else "poll"
        print(f"{executable}: ready-fd {case} wake passed for INT, TERM, HUP")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
