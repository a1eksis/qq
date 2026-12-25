#!/usr/bin/env python3
"""Exercise direct Linux signal installation and poll wakeups."""
import argparse
import select
import shlex
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from direct_host import direct_runner

ROOT = Path(__file__).resolve().parents[1]
CASES = ("signal_linux", "signal_waiters_linux", "signal_accept_linux")


def build(qq: Path, directory: Path):
    for target in ("x86_64-linux", "aarch64-linux", "riscv64-linux"):
        runner = direct_runner(target, ROOT)
        if runner is None:
            raise RuntimeError(f"no runner available for {target}")
        output = directory / target
        output.mkdir()
        for case in CASES:
            binary = output / case
            subprocess.run(
                [qq, "build", "--release", "--verify-output", "-t", target,
                 "-o", binary, ROOT / "tests/qq" / f"{case}.qq"],
                cwd=ROOT, check=True, timeout=30,
            )
            yield (*runner, str(binary))


def ready(pipe):
    # The marker can span writes. A partial line must not bypass the setup deadline.
    deadline = time.monotonic() + 5
    marker = b"READY\n"
    data = b""
    while len(data) < len(marker):
        timeout = deadline - time.monotonic()
        if timeout <= 0 or not select.select([pipe], [], [], timeout)[0]:
            return False
        chunk = pipe.read1(len(marker) - len(data))
        if not chunk:
            return False
        data += chunk
    return data == marker


def check(commands) -> int:
    for command in commands:
        executable = command[-1]
        is_accept = Path(executable).stem.startswith("signal_accept")
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
                try:
                    if not ready(proc.stdout):
                        print(f"{executable}: signal {sig} setup failed", file=sys.stderr)
                        return 1
                    proc.stdin.write(b"x")
                    proc.stdin.flush()
                    proc.send_signal(sig)
                    status = proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    print(f"{executable}: signal {sig} did not wake", file=sys.stderr)
                    return 1
                finally:
                    if proc.poll() is None:
                        proc.kill()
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
        return check(build(args.qq.resolve(), Path(directory)))


if __name__ == "__main__":
    raise SystemExit(main())
