#!/usr/bin/env python3
"""Generate a mixed-entropy corpus and compare byte-correct gzip encoders."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import zlib

ROOT = pathlib.Path(__file__).resolve().parents[3]
APP = pathlib.Path(__file__).with_name("main.qq")
MIB = 1024 * 1024
CHUNK = MIB

sys.path.insert(0, str(ROOT / "bench"))
from measure import round_orders


def digest_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(4 * MIB), b""):
            h.update(block)
    return h.hexdigest()


def make_ndjson(path: pathlib.Path, minimum: int) -> None:
    """Emit deterministic, variable records. Keep the last row complete."""
    rng = random.Random(0x71716A736F6E)
    routes = ["/v2/jobs", "/v1/docs", "/v1/search", "/v1/sessions", "/v2/metrics",
              "/v2/events", "/v1/rates", "/v3/comments", "/v1/users", "/v1/cards"]
    statuses = [200] * 10 + [201, 204, 302, 400, 404, 408, 429, 500, 503]
    regions = ["us-east", "us-west", "eu-central", "au-south", "ap-northeast"]
    verbs = ["GET", "GET", "GET", "POST", "PATCH", "DELETE"]
    size = rows = 0
    with path.open("wb") as out:
        while size < minimum:
            timestamp = 1704067200000 + rows * 5 + rng.randrange(5)
            region = rng.choice(regions)
            method = rng.choice(verbs)
            route = rng.choice(routes)
            item = rng.randrange(1, 100000)
            status = rng.choice(statuses)
            elapsed = rng.randrange(5, 1800)
            sent = rng.randrange(1, 32768)
            request = rng.getrandbits(64)
            cached = "true" if method == "GET" and rng.getrandbits(1) else "false"
            row = (f'{{"ts_ms":{timestamp},"region":"{region}","method":"{method}","path":"{route}/{item}",'
                   f'"status":{status},"latency_ms":{elapsed},"bytes":{sent},"id":"{request:016x}","cached":{cached}}}\n')
            size += out.write(row.encode("ascii"))
            rows += 1


def make_corpus(path: pathlib.Path, size_mib: int, profile: str = "mixed") -> None:
    if size_mib < 200:
        raise ValueError("corpus must be at least 200 MiB")
    if profile == "ndjson":
        make_ndjson(path, size_mib * MIB)
        return
    if profile not in ("mixed", "history"):
        raise ValueError("unknown corpus profile")
    rng = random.Random(0x71712D677A6970 + (profile == "history"))
    total = size_mib * MIB
    section = total // 4
    tail = total - section * 4
    if profile == "history":
        with path.open("wb") as out:
            json_line = b'{"time":"2026-12-24T12:34:56Z","level":"info","method":"POST","path":"/v1/items","status":200,"bytes":65535}\n'
            for _ in range(section // len(json_line)):
                out.write(json_line)
            while out.tell() < section:
                out.write(json_line[: section - out.tell()])
            base = rng.randbytes(8192)
            left = section
            phase = 0
            while left:
                rotated = base[phase:] + base[:phase]
                block = rotated * 2
                n = min(2 * len(base), left)
                out.write(block[:n])
                left -= n
                phase = (phase + 19) & (len(base) - 1)
            left = section
            while left:
                n = min(CHUNK, left)
                raw = bytearray(rng.randbytes(n))
                for i, value in enumerate(raw):
                    if value < 205:
                        raw[i] = 65
                out.write(raw)
                left -= n
            left = section + tail
            while left:
                n = min(CHUNK, left)
                out.write(rng.randbytes(n))
                left -= n
        return
    log_line = b"2026-12-24T12:34:56Z INFO worker=qq-gzip route=/compress bytes=65535 status=200\n"
    with path.open("wb") as out:
        for _ in range(section // len(log_line)):
            out.write(log_line)
        while out.tell() < section:
            out.write(log_line[: section - out.tell()])
        left = section
        while left:
            n = min(CHUNK, left)
            out.write(rng.randbytes(n))
            left -= n
        skew_remaining = section
        while skew_remaining:
            n = min(CHUNK, skew_remaining)
            raw = bytearray(rng.randbytes(n))
            for i, value in enumerate(raw):
                if value < 205:
                    raw[i] = 65
            out.write(raw)
            skew_remaining -= n
        mixed_remaining = section + tail
        line = b"route=/api/v1/items status=200 bytes=1024\n"
        motif = (line * (CHUNK // len(line) + 1))[:CHUNK]
        while mixed_remaining:
            n = min(CHUNK, mixed_remaining)
            if (mixed_remaining // CHUNK) & 1:
                out.write(motif[:n])
            else:
                out.write(rng.randbytes(n))
            mixed_remaining -= n


def rss_timer() -> str | None:
    # GNU Time forks a fresh child. Direct wait4 from Python can include the driver's heap.
    for tool in ("gtime", "time"):
        path = shutil.which(tool)
        if path:
            version = subprocess.run([path, "--version"], capture_output=True, text=True)
            if "gnu time" in version.stdout.lower():
                return path
    return None


def run_timed(name, cmd, output, to_stdout, timer, child_env):
    output.unlink(missing_ok=True)
    peak = output.with_suffix(".rss")
    if timer:
        peak.unlink(missing_ok=True)
        cmd = [timer, "-o", str(peak), "-f", "%M", "--", *cmd]
    start = time.perf_counter_ns()
    if to_stdout:
        with output.open("wb") as f:
            done = subprocess.run(cmd, stdout=f, stderr=subprocess.PIPE, env=child_env)
    else:
        done = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=child_env)
    elapsed = (time.perf_counter_ns() - start) / 1e9
    if done.returncode:
        raise RuntimeError(f"{name} failed with {done.returncode}: {done.stderr.decode(errors='replace')}")
    kib = int(peak.read_text()) if timer else 0
    return output.stat().st_size, elapsed, kib or None


def verify(path: pathlib.Path, expected_sha: str, expected_size: int) -> None:
    decoder = zlib.decompressobj(31)
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        while block := f.read(CHUNK):
            while block:
                if decoder.eof:
                    raise RuntimeError(f"trailing gzip data in {path.name}")
                plain = decoder.decompress(block, min(CHUNK, expected_size - total + 1))
                if decoder.unused_data:
                    raise RuntimeError(f"trailing gzip data in {path.name}")
                block = decoder.unconsumed_tail
                total += len(plain)
                if total > expected_size:
                    raise RuntimeError(f"oversized decoded data in {path.name}")
                h.update(plain)
    if not decoder.eof:
        raise RuntimeError(f"incomplete gzip data in {path.name}")
    if total != expected_size or h.hexdigest() != expected_sha:
        raise RuntimeError(f"decoded output mismatch for {path.name}: {total} bytes, sha256 {h.hexdigest()}")


def build_qq(qq, binary, child_env):
    compiler_sha = digest_file(qq)
    report = subprocess.run([qq, "safety", "--json", APP], env=child_env, capture_output=True, text=True)
    if report.returncode:
        raise RuntimeError(report.stderr or report.stdout)
    safety = json.loads(report.stdout)
    checks = ("root_unsafe_blocks", "root_uses_mem", "root_extern", "ownership_errors", "possible_leaks", "disproved")
    if not safety["ok"] or any(safety[k] != 0 for k in checks):
        raise RuntimeError("qq safety gate failed")
    print(" ".join(f"{k}={safety[k]}" for k in (*checks, "reachable_trust_count", "reachable_extern_count")))
    receipt = binary.with_suffix(".json")
    build = subprocess.run([qq, "build", "--release", "--receipt", receipt, "-o", binary, APP],
                           env=child_env, capture_output=True, text=True)
    if build.returncode:
        raise RuntimeError(f"qq build failed: {build.stderr or build.stdout}")
    proof = json.loads(receipt.read_text())
    if not proof["release"] or proof["artifact_sha256"] != digest_file(binary) or compiler_sha != digest_file(qq):
        raise RuntimeError("qq compiler changed or the release binary differs from its receipt")
    print(f"qq={qq} compiler={proof['compiler']} target={proof['target']} release=yes compiler_sha256={compiler_sha} "
          f"source_sha256={proof['source_sha256']} artifact_sha256={proof['artifact_sha256']}")
    return proof["artifact_sha256"]


def python_compress(level: int) -> str:
    return f"""import sys,zlib
i,o=sys.argv[1:]
c=zlib.compressobj({level},zlib.DEFLATED,31)
with open(i,'rb') as a,open(o,'wb') as b:
 while q:=a.read(65535):
  b.write(c.compress(q))
 b.write(c.flush())
"""


def compare(jobs, runs, timer, child_env, expected_sha, expected_size):
    measured = {name: [] for name in jobs}
    sizes = {}
    peaks = {name: [] for name in jobs}
    for number, order in enumerate(round_orders(jobs, runs, 0), 1):
        for name in order:
            cmd, output, to_stdout = jobs[name]
            size, elapsed, kib = run_timed(name, cmd, output, to_stdout, timer, child_env)
            verify(output, expected_sha, expected_size)
            if sizes.setdefault(name, size) != size:
                raise RuntimeError(f"{name} output size varied across runs")
            measured[name].append(elapsed)
            if kib:
                peaks[name].append(kib)
            print(f"round={number} {name} output_bytes={size} wall_s={elapsed:.6f} "
                  f"peak_kib={kib or 'unavailable'} verified=yes", flush=True)
    for name, times in measured.items():
        size = sizes[name]
        elapsed = statistics.median(times)
        speed = expected_size / elapsed
        print(f"median {name} output_bytes={size} ratio={size / expected_size:.9f} wall_s={elapsed:.6f} "
              f"MB_s={speed / 1e6:.2f} MiB_s={speed / MIB:.2f} max_peak_kib={max(peaks[name], default='unavailable')} "
              f"rss_samples={len(peaks[name])}/{runs} verified=all")
        if name != "qq":
            diff = sizes["qq"] - size
            print(f"reference={name} qq_minus_reference_bytes={diff:+d} qq_relative_pct={100 * diff / size:+.6f} "
                  f"qq_within_1pct={100 * abs(diff) <= size}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--size-mib", type=int, default=200)
    ap.add_argument("--profile", choices=("mixed", "history", "ndjson"), default="mixed",
                    help="ndjson rounds the requested size up to a complete record")
    ap.add_argument("--input", type=pathlib.Path, help="use an existing file of at least 200 MiB instead of generating one")
    ap.add_argument("--runs", type=int, default=9)
    ap.add_argument("--level", type=int, choices=(1, 6, 9), default=6)
    ap.add_argument("--qq-bin", default=str(ROOT / "bin" / "qq"))
    references = {
        "flate2-rust": "flate2-rust-backend",
        "flate2-zng": "flate2-zlib-ng",
        "klauspost": "klauspost-compress",
        "zig": "zig-flate",
    }
    for flag, label in references.items():
        ap.add_argument(f"--{flag}-bin", help=f"{label} gzip encoder accepting INPUT OUTPUT LEVEL")
    ap.add_argument("--keep", action="store_true", help="keep generated corpus and outputs")
    args = ap.parse_args()
    if args.input and (not args.input.is_file() or args.input.stat().st_size < 200 * MIB):
        ap.error("--input must be a file of at least 200 MiB")
    if args.size_mib < 200:
        ap.error("--size-mib must be at least 200")
    if args.runs < 1:
        ap.error("--runs must be positive")
    qq = pathlib.Path(args.qq_bin).resolve()
    if not qq.is_file():
        ap.error(f"qq compiler not found at {qq}")
    gzip = shutil.which("gzip")
    if not gzip:
        ap.error("gzip not found")
    temp = pathlib.Path(tempfile.mkdtemp(prefix="qq-gzip-"))
    corpus = args.input.resolve() if args.input else temp / "mixed.bin"
    binary = temp / "qq-gzip"
    try:
        child_env = {"PATH": os.environ.get("PATH", os.defpath), "QQ_STD": str(ROOT / "std")}
        if os.environ.get("CARGO_TARGET_DIR"):
            child_env["CARGO_TARGET_DIR"] = os.environ["CARGO_TARGET_DIR"]
        binary_sha = build_qq(qq, binary, child_env)
        level = str(args.level)
        jobs = {
            "qq": ([binary, corpus, temp / "qq.gz", level], temp / "qq.gz", False),
            f"gzip -{level}": ([gzip, "-n", f"-{level}", "-c", corpus], temp / "gzip.gz", True),
            f"python-zlib-{level}": ([sys.executable, "-c", python_compress(args.level), corpus, temp / "python.gz"], temp / "python.gz", False),
        }
        for flag, label in references.items():
            executable = getattr(args, flag.replace("-", "_") + "_bin")
            if executable:
                binary_path = pathlib.Path(executable).resolve()
                if not binary_path.is_file():
                    raise RuntimeError(f"reference binary not found at {binary_path}")
                output = temp / f"{label}.gz"
                jobs[label] = ([binary_path, corpus, output, level], output, False)
        timer = rss_timer()
        print(f"rounds={args.runs} warmups=0 rss_timer={timer or 'unavailable'} "
              f"affinity={sorted(os.sched_getaffinity(0)) if hasattr(os, 'sched_getaffinity') else 'unknown'}")
        version = subprocess.check_output([gzip, "--version"], text=True, env=child_env).splitlines()[0]
        print(f"python_zlib={zlib.ZLIB_RUNTIME_VERSION} gzip={version} gzip_flags=-n,-{level},-c")
        hashes = {name: digest_file(pathlib.Path(cmd[0])) for name, (cmd, _, _) in jobs.items()}
        for name, sha in hashes.items():
            print(f"encoder={name} executable_sha256={sha}")
        if hashes["qq"] != binary_sha:
            raise RuntimeError("qq executable changed after build")
        if not args.input:
            make_corpus(corpus, args.size_mib, args.profile)
        expected_sha = digest_file(corpus)
        expected_size = corpus.stat().st_size
        profile = "file" if args.input else args.profile
        print(f"input_bytes={expected_size} input_sha256={expected_sha} profile={profile} level={level}", flush=True)
        compare(jobs, args.runs, timer, child_env, expected_sha, expected_size)
        for name, (cmd, _, _) in jobs.items():
            if hashes[name] != digest_file(pathlib.Path(cmd[0])):
                raise RuntimeError(f"executable changed during benchmark: {name}")
        if args.keep:
            print(f"artifacts={temp}")
        else:
            shutil.rmtree(temp)
    except Exception as exc:
        print(f"gzip benchmark failed: {exc}", file=sys.stderr)
        print(f"artifacts={temp}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
