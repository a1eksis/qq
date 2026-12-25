#!/usr/bin/env python3
"""Exercise persistent readiness, timer polling and process signal wakeups."""

import argparse
from pathlib import Path
import select
import signal
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCES = (ROOT / "tests/qq/reactor_signal.qq", ROOT / "tests/qq/reactor_signal_fallback.qq")


def run(binary, runner):
    proc = subprocess.Popen([*runner, str(binary)], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    ready, _, _ = select.select([proc.stdout], [], [], 5)
    assert ready and proc.stdout.readline() == b"READY\n", proc.args
    proc.send_signal(signal.SIGINT)
    try:
        stdout, stderr = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout, stderr = proc.communicate()
        raise AssertionError((proc.args, stdout, stderr))
    assert (proc.returncode, stdout, stderr) == (0, b"2\n", b""), (proc.returncode, stdout, stderr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, required=True)
    parser.add_argument("--targets", nargs="*", default=["x86_64-linux", "aarch64-linux", "riscv64-linux"])
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_reactor_") as temp:
        for target in args.targets:
            binary = Path(temp) / target
            runner = [] if target == "x86_64-linux" else ["qemu-aarch64", "-cpu", "cortex-a53"] if target == "aarch64-linux" else ["qemu-riscv64"]
            for index, source in enumerate(SOURCES):
                output = binary.with_name(f"{target}-{index}")
                built = subprocess.run([str(args.qq.resolve()), "build", "--release", "--verify-output", "-t", target, "-o", str(output), str(source)], cwd=ROOT, capture_output=True, timeout=30)
                assert built.returncode == 0, (target, source, built.stderr)
                run(output, runner)
            print(f"{target} signal interrupted both reactor paths")
    print(f"PASS reactor signal tests on {len(args.targets)} targets")


if __name__ == "__main__":
    main()
