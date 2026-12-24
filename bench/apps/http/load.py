"""Run a closed-loop HTTP/1.1 batch, including connection establishment."""

from contextlib import contextmanager
import gzip
from hashlib import sha256
import math
import os
from pathlib import Path
import selectors
import subprocess
import time

from check import contract, probe, require, response_bytes, usage

PERCENTILES = {"p50": 5000, "p99": 9900, "p99.9": 9990, "p99.99": 9999}
HEADER = b"request-start,DNS,DNS+dialup,Response-delay,request-duration,bytes,status"


def cpu_list(cpus):
    return ",".join(map(str, cpus))


def port_line(pipe, timeout=10):
    deadline = time.monotonic() + timeout
    line = b""
    with selectors.DefaultSelector() as sel:
        sel.register(pipe, selectors.EVENT_READ)
        while b"\n" not in line:
            remaining = deadline - time.monotonic()
            require(remaining > 0 and sel.select(remaining), "server readiness timeout")
            part = os.read(pipe.fileno(), 80 - len(line))
            require(part, ("missing or oversized readiness line", line))
            line += part
    name, port = line.split()
    require(name == b"PORT" and port.isdigit() and 1 <= int(port) <= 65535, line)
    return int(port)


@contextmanager
def server(measure, exe, cpus, result):
    cmd = ["taskset", "-c", cpu_list(cpus), measure, str(os.getpid()), exe, str(len(cpus))]
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
    try:
        yield port_line(proc.stdout)
        proc.terminate()
        out = proc.communicate(timeout=5)[0].split()
        require(proc.returncode == 0 and len(out) == 3 and out[0] == b"RSS_KIB", (proc.returncode, out))
        peak, current = map(int, out[1:])
        result["end_kib"] = current if current > 0 else None
        result["peak_kib"] = peak if peak > 0 else None
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        proc.stdout.close()


def validate(measure, exe, cpus):
    with server(measure, exe, cpus, {}) as port:
        return contract(port)


def metrics(data, connections, requests, expected):
    lines = data.splitlines()
    require(len(lines) == requests + 1 and lines[0] == HEADER, ("oha CSV", len(lines), requests))
    total = dials = 0
    last_dial = last_first = end = max_dial = 0
    start = math.inf
    latencies, starts = [], []
    for line in lines[1:]:
        t, dns, dial, delay, elapsed, size, status = line.split(b",")
        t, dns, dial, delay, elapsed = map(float, (t, dns, dial, delay, elapsed))
        require(0 <= t and 0 <= dns <= dial <= delay <= elapsed and 0 < elapsed and math.isfinite(t + elapsed), line)
        size = int(size)
        require(status == b"200" and size > 0, line)
        total += size
        start = min(start, t)
        end = max(end, t + elapsed)
        if dial:
            dials += 1
            last_dial = max(last_dial, t + dial)
            max_dial = max(max_dial, dial)
            last_first = max(last_first, t + elapsed)
        starts.append(t)
        latencies.append(elapsed)
    require(dials == connections, ("TCP dials", dials, connections))
    require(total == expected, ("response bytes", total, expected))
    span = end - start
    avg = math.fsum(latencies) / span
    require(0 < avg <= connections + 0.001, ("average requests in flight", avg))
    latencies.sort()
    # Match oha's zero-based order statistics on the complete sample.
    us = {k: latencies[n * requests // 10_000] * 1e6 for k, n in PERCENTILES.items()}
    after = sum(t >= last_first for t in starts)
    return dict(requests=requests, response_bytes=total, connections=dials, latency_us=us,
                after_first_wave=after, first_wave_ms=(last_first - start) * 1000,
                avg_inflight=avg, startup_fraction=1 - after / requests,
                rps=requests / span, span_s=span, max_dial_ms=max_dial * 1000,
                after_last_dial=sum(t >= last_dial for t in starts), csv_sha256=sha256(data).hexdigest())


def sample(measure, exe, cpus, oha, load_cpus, tasks, inputs, connections, requests, raw):
    result = dict(server_cpus=cpus, load_cpus=load_cpus)
    body = ["-Z", inputs] if len(tasks) > 1 else ["-d", usage(*tasks[0]).decode("ascii")]
    with server(measure, exe, cpus, result) as port:
        probe(port, tasks)
        cmd = ["taskset", "-c", cpu_list(load_cpus), oha, "--worker-threads", str(len(load_cpus)),
               "--no-tui", "--no-color", "--http-version", "1.1", "--redirect", "0", "--output-format", "csv",
               "-c", str(connections), "-n", str(requests), "-m", "POST", "-T", "application/json",
               *body, f"http://127.0.0.1:{port}/usage"]
        output = subprocess.check_output(cmd, timeout=120)
        hits = probe(port, tasks, requests)
    result["hits"] = hits
    result.update(metrics(output, connections, requests, response_bytes(tasks, hits, requests)))
    compressed = gzip.compress(output, compresslevel=1, mtime=0)
    Path(raw).write_bytes(compressed)
    result["raw_sha256"] = sha256(compressed).hexdigest()
    return result
