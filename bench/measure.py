"""Command timing and per-process peak resident memory for the benchmark suites.

>>> cmd = [sys.executable, "-c", "print(42)"]
>>> median, minimum, result = bench(cmd, runs=1, warmup=0)
>>> median == minimum and result.stdout.strip() == "42"
True
>>> size = peak_rss(cmd)
>>> size is None or size > 0
True
"""
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH_QQ = os.path.join(ROOT, "bench", "kernels", "mix.qq")
RUN_A64 = sys.platform == "darwin" and platform.machine() == "arm64"


def host():
    cpu = platform.machine()
    system = f"{platform.system()} {platform.release()}"
    if sys.platform == "darwin":
        system = f"macOS {platform.mac_ver()[0]}"
        try:
            cpu = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True, stderr=subprocess.DEVNULL).strip()
        except (OSError, subprocess.CalledProcessError):
            pass
    return f"{cpu} ({system}, {os.cpu_count()} logical CPUs)"


def require_tools(*names):
    missing = [name for name in names if not shutil.which(name)]
    if missing:
        raise SystemExit(f"Missing executable(s): {', '.join(missing)}")


def run(cmd, cwd=ROOT, env=None, ok_codes=(0,)):
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    if p.returncode not in ok_codes:
        msg = (p.stderr + p.stdout).strip()
        raise RuntimeError(f"{msg}\nExit {p.returncode}: {' '.join(map(str, cmd))}".strip())
    return p


def bench(cmd, runs=5, warmup=2, cwd=ROOT, env=None, ok_codes=(0,), stable=True):
    times = []
    previous = None
    for i in range(warmup + runs):
        start = time.perf_counter_ns()
        p = run(cmd, cwd, env, ok_codes)
        elapsed = time.perf_counter_ns() - start
        if i >= warmup:
            times.append(elapsed / 1e6)
        result = (p.returncode, p.stdout if stable else None)
        if previous is not None and previous != result:
            raise RuntimeError(f"Inconsistent results for {cmd[0]} on run {i + 1}")
        previous = result
    return statistics.median(times), min(times), p


def peak_rss(cmd, cwd=ROOT, env=None):
    """Return peak RSS in bytes for this invocation, independent of previous children."""
    if sys.platform not in ("darwin", "linux") or not hasattr(os, "wait4"):
        return None
    # Only RSS is needed here. Leave stderr visible and avoid pipes while waiting.
    with subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.DEVNULL) as child:
        _, status, usage = os.wait4(child.pid, 0)
        child.returncode = os.waitstatus_to_exitcode(status)
        if child.returncode:
            raise subprocess.CalledProcessError(child.returncode, cmd)
        return usage.ru_maxrss * (1024 if sys.platform == "linux" else 1) or None


def fmt_rss(size):
    return f"{size / (1024 * 1024):.2f} MiB" if size is not None else "—"
