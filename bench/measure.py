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
import tempfile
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
    return bench_group({0: cmd}, runs, warmup, cwd, env, ok_codes, stable)[0]


def round_orders(commands, runs, warmup):
    """Balance three to five programs by position and predecessor. Rotate other group sizes.

    >>> from itertools import permutations
    >>> from collections import Counter
    >>> rows = list(round_orders("ABC", 6, 2))[2:]
    >>> set(rows) == set(permutations("ABC"))
    True
    >>> stream = rows[-1][-1:] + sum(rows, ())
    >>> Counter(zip(stream, stream[1:])) == {p: 3 for p in permutations("ABC", 2)}
    True
    >>> rows = list(round_orders("ABCD", 12, 1))
    >>> pairs = set(permutations("ABCD", 2))
    >>> {(x[-1], y[0]) for x, y in zip(rows, rows[1:])} == pairs
    True
    >>> for i in (1, 5, 9):
    ...     block = rows[i:i+4]
    ...     assert all(set(col) == set("ABCD") for col in zip(*block))
    ...     assert {p for row in block for p in zip(row, row[1:])} == pairs
    >>> rows = list(round_orders("ABCDE", 10, 1))[1:]
    >>> all(Counter(col) == Counter("ABCDE" * 2) for col in zip(*rows))
    True
    >>> Counter(p for row in rows for p in zip(row, row[1:])) == {p: 2 for p in permutations("ABCDE", 2)}
    True
    """
    order = tuple(commands)
    if len(order) == 5:
        # A Williams design for an odd number of treatments needs both directions.
        first = (0, 1, 4, 2, 3)
        for i in range(-warmup, runs):
            row = first if i % 10 < 5 else reversed(first)
            yield tuple(order[(j + i) % 5] for j in row)
        return
    if len(order) == 3:
        # All six permutations, with each transition between rounds once.
        a, b, c = order
        rows = ((a, b, c), (a, c, b), (c, b, a), (b, a, c), (b, c, a), (c, a, b))
    elif len(order) == 4:
        # Three four-round blocks also balance transitions between rounds.
        a, b, c, d = order
        rows = (
            (c, d, a, b), (d, b, c, a), (b, a, d, c), (a, c, b, d),
            (a, c, d, b), (c, b, a, d), (b, d, c, a), (d, a, b, c),
            (b, d, a, c), (d, c, b, a), (c, a, d, b), (a, b, c, d),
        )
    else:
        for _ in range(warmup + runs):
            yield order
            order = order[1:] + order[:1]
        return

    # Count warmups backwards so measured rounds always start at row zero.
    for i in range(-warmup, runs):
        yield rows[i % len(rows)]


def bench_group(commands, runs=5, warmup=2, cwd=ROOT, env=None, ok_codes=(0,), stable=True):
    """Check each program against its own previous output."""
    times = {key: [] for key in commands}
    last = {}
    for i, order in enumerate(round_orders(commands, runs, warmup)):
        for key in order:
            cmd = commands[key]
            start = time.perf_counter_ns()
            p = run(cmd, cwd, env, ok_codes)
            elapsed = time.perf_counter_ns() - start
            if i >= warmup:
                times[key].append(elapsed / 1e6)
            prev = last.get(key)
            if prev and (prev.returncode != p.returncode or (stable and prev.stdout != p.stdout)):
                raise RuntimeError(f"Inconsistent results for {cmd[0]} on run {i + 1}")
            last[key] = p
    return {key: (statistics.median(ts), min(ts), last[key]) for key, ts in times.items()}


# Keep each implementation accountable even if all the others produce the same wrong answer.
CHECKSUMS = {
    "mix_work": "9505040092296301030",
    "fib_rec": "39088169",
    "sieve": "664579",
    "quicksort": "11967800814192682585",
    "matmul": "34350821377536",
    "hashmap": "568497743389876",
    "byte_scan": "3746157612040978584",
    "par_mix": "7844695718311162781",
    "par_mix_dyn": "7844695718311162781",
    "div_mix": "985808928293402039",
    "iface_disp": "674857985",
}


def bench_kernel(name, binaries, runs=5):
    expected = CHECKSUMS[name]
    results = bench_group({key: [exe] for key, exe in binaries.items()}, runs)
    outputs = {}
    for key, (_, _, p) in results.items():
        output = p.stdout[:-1] if p.stdout.endswith("\n") else p.stdout
        outputs[key] = output
    if any(out != expected for out in outputs.values()):
        raise AssertionError(f"{name}: expected {expected}, got {outputs}")
    return {key: f"{med:.2f} / {mn:.2f}" for key, (med, mn, _) in results.items()}, expected


def peak_rss(cmd, cwd=ROOT, env=None):
    """Return peak RSS in bytes for this invocation, independent of previous children."""
    if sys.platform not in ("darwin", "linux") or not hasattr(os, "wait4"):
        return None
    if sys.platform == "linux":
        time_bin = shutil.which("time")
        if time_bin:
            try:
                version = subprocess.run(
                    [time_bin, "--version"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
            except OSError:
                version = None
            if version and "gnu time" in version.stdout.lower():
                path = None
                try:
                    with tempfile.NamedTemporaryFile(
                        mode="w", prefix="qq-rss-", suffix=".txt", delete=False
                    ) as output:
                        path = output.name
                    measured = subprocess.run(
                        [
                            time_bin,
                            "-f",
                            "%M",
                            "-o",
                            path,
                            "--",
                            *(str(part) for part in cmd),
                        ],
                        cwd=cwd,
                        env=env,
                        stdout=subprocess.DEVNULL,
                        check=False,
                    )
                    if measured.returncode:
                        raise subprocess.CalledProcessError(measured.returncode, cmd)
                    with open(path, encoding="ascii") as output:
                        value = output.read().strip()
                    if not value.isdigit():
                        raise RuntimeError(f"GNU time returned invalid RSS: {value!r}")
                    return int(value) * 1024 or None
                finally:
                    if path:
                        try:
                            os.unlink(path)
                        except FileNotFoundError:
                            pass
    # Only RSS is needed here. Leave stderr visible and avoid pipes while waiting.
    with subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.DEVNULL) as child:
        _, status, usage = os.wait4(child.pid, 0)
        child.returncode = os.waitstatus_to_exitcode(status)
        if child.returncode:
            raise subprocess.CalledProcessError(child.returncode, cmd)
        return usage.ru_maxrss * (1024 if sys.platform == "linux" else 1) or None


def fmt_rss(size):
    return f"{size / (1024 * 1024):.2f} MiB" if size is not None else "—"
