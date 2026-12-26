#!/usr/bin/env python3
"""Check descriptor handling, signal wakeups, and empty waits on Linux targets."""

import argparse
import platform
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile

from direct_linux import ROOT, TARGETS, programs, started

SIGNALS = (
    "reactor_signal",
    "reactor_signal_fallback",
    "reactor_timer_cancel_signal",
)
TIMER_HEAP = "reactor_timer_cancel_heap"
TERMINATION_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
DESCRIPTORS = (
    "poll_fd_width_linux",
    "reactor_del_linux",
    "reactor_batches_linux",
    "reactor_empty_wait_linux",
)


def interrupt(command, signum):
    with started(command, cwd=ROOT, stderr=subprocess.PIPE) as proc:
        proc.send_signal(signum)
        stdout, stderr = proc.communicate(timeout=5)
        expected_stdout = f"{signum}\n".encode()
        if (proc.returncode, stdout, stderr) != (0, expected_stdout, b""):
            raise AssertionError((proc.args, proc.returncode, stdout, stderr))


def exercise(command, case):
    if case == "reactor_timer_cancel_signal":
        for signum in TERMINATION_SIGNALS:
            interrupt(command, signum)
    elif case in SIGNALS:
        interrupt(command, signal.SIGINT)
    else:
        subprocess.run(command, cwd=ROOT, check=True, timeout=5)


def stage0_native_signal_and_timer(compiler, directory):
    directory.mkdir()
    for case in SIGNALS + (TIMER_HEAP,):
        binary = directory / case
        subprocess.run(
            [compiler, "build", "--release", "-t", "native", "-o", binary,
             ROOT / "tests/qq" / f"{case}.qq"],
            cwd=ROOT, check=True, timeout=30,
        )
        exercise([str(binary)], case)
    print("PASS Stage 0 native reactor signal and timer tests")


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


def native_clock_retry(compiler, directory, targets):
    machine = platform.machine()
    target = f"{machine}-linux"
    if platform.system() != "Linux" or target not in targets:
        return
    wait_syscall = "epoll_wait" if machine == "x86_64" else "epoll_pwait"
    strace = shutil.which("strace")
    if strace is None:
        print("SKIP direct reactor clock faults without strace")
        return
    directory.mkdir()
    command, = programs(compiler, directory, ("reactor_clock_retry_linux",), (target,))
    interrupt = ["-e", f"inject={wait_syscall}:error=EINTR:when=1"]
    for expected, faults in (
        (b"timeout\n", []),
        (b"timeout\n", interrupt),
        (b"net\n", ["-e", "inject=clock_gettime:error=EPERM:when=1"]),
        (b"net\n", interrupt + ["-e", "inject=clock_gettime:error=EINVAL:when=2"]),
    ):
        result = subprocess.run(
            [strace, "-qq", "-e", f"trace=clock_gettime,{wait_syscall}", *faults, *command],
            cwd=ROOT, capture_output=True, check=True, timeout=5,
        )
        if result.stdout != expected:
            raise AssertionError((faults, expected, result.stdout, result.stderr))
    print(f"PASS {target} reactor clock faults")


def c11_clock_retry(compiler, directory):
    if platform.system() != "Linux":
        return
    directory.mkdir()
    source, binary = directory / "clock.c", directory / "clock"
    subprocess.run(
        [compiler, "build", "--release", "-t", "c11", "-o", source,
         ROOT / "tests/qq/reactor_clock_retry_linux.qq"],
        cwd=ROOT, check=True, timeout=30,
    )
    subprocess.run(
        ["cc", "-std=c11", "-O2", source, ROOT / "bench/fixtures/reactor_clock_retry.c",
         "-Wl,--wrap=clock_gettime,--wrap=epoll_wait", "-pthread", "-lm", "-o", binary],
        cwd=ROOT, check=True, timeout=30,
    )
    for case in ("plain", "initial", "retry", "stale", "zero", "backwards", "expired"):
        expected = b"timeout\n" if case in ("plain", "zero", "expired") else b"net\n"
        result = subprocess.run([binary], env={"QQ_REACTOR_CASE": case}, capture_output=True,
                                cwd=ROOT, check=True, timeout=5)
        if (result.stdout, result.stderr) != (expected, b""):
            raise AssertionError((case, expected, result.stdout, result.stderr))
    print(f"PASS {compiler.name} C11 reactor clock faults")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, required=True)
    parser.add_argument("--stage0-native-qqc", type=Path,
                        help="also run signal, timer and empty-wait fixtures via Stage 0 native C11")
    parser.add_argument("--targets", nargs="+", choices=TARGETS, default=TARGETS)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_reactor_") as temp:
        cases = SIGNALS + (TIMER_HEAP,) + DESCRIPTORS
        for command in programs(args.qq.resolve(), Path(temp), cases, args.targets, a64_cpu="cortex-a53"):
            exercise(command, Path(command[-1]).name)
        native_clock_retry(args.qq.resolve(), Path(temp) / "clock-retry", args.targets)
        c11_clock_retry(args.qq.resolve(), Path(temp) / "clock-retry-selfhost")
        if args.stage0_native_qqc:
            c11_clock_retry(args.stage0_native_qqc.resolve(), Path(temp) / "clock-retry-stage0")
            stage0_native_signal_and_timer(str(args.stage0_native_qqc.resolve()),
                                           Path(temp) / "stage0-native")
            stage0_native_empty_wait(str(args.stage0_native_qqc.resolve()),
                                     Path(temp) / "stage0-native-empty-wait")
    print(f"PASS poll and reactor tests on {len(args.targets)} targets")


if __name__ == "__main__":
    main()
