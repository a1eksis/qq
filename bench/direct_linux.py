"""Build direct Linux fixtures and wait for their signal handlers."""
from contextlib import contextmanager
from pathlib import Path
import select
import subprocess
import time

from direct_host import direct_runner

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ("x86_64-linux", "aarch64-linux", "riscv64-linux")


def programs(qq, directory, cases, targets=TARGETS, *, a64_cpu=None):
    for target in targets:
        runner = direct_runner(target, ROOT)
        if runner is None:
            raise RuntimeError(f"no runner available for {target}")
        if runner and target == "aarch64-linux" and a64_cpu:
            runner = (*runner, "-cpu", a64_cpu)
        output = directory / target
        output.mkdir()
        for case in cases:
            binary = output / case
            subprocess.run(
                [qq, "build", "--release", "--verify-output", "-t", target,
                 "-o", binary, ROOT / "tests/qq" / f"{case}.qq"],
                cwd=ROOT, check=True, timeout=30,
            )
            yield (*runner, str(binary))


def ready(pipe):
    # A partial marker must not turn the setup deadline into a blocking readline.
    deadline = time.monotonic() + 5
    marker = b"READY\n"
    while marker:
        timeout = deadline - time.monotonic()
        if timeout <= 0 or not select.select([pipe], [], [], timeout)[0]:
            return False
        chunk = pipe.read1(len(marker))
        if not chunk or not marker.startswith(chunk):
            return False
        marker = marker[len(chunk):]
    return True


@contextmanager
def started(command, **options):
    with subprocess.Popen(command, stdout=subprocess.PIPE, **options) as proc:
        try:
            if not ready(proc.stdout) or proc.poll() is not None:
                raise RuntimeError(f"signal setup failed for {command}")
            yield proc
        finally:
            if proc.poll() is None:
                proc.kill()
