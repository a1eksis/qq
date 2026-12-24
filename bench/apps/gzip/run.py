#!/usr/bin/env python3
"""Generate a mixed-entropy corpus and compare byte-correct gzip encoders."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import pathlib
import random
import statistics
import shutil
import subprocess
import sys
import tempfile
import time
import zlib

ROOT = pathlib.Path(__file__).resolve().parents[3]
APP = pathlib.Path(__file__).with_name("main.qq")
MIB = 1024 * 1024
CHUNK = 1024 * 1024


def digest_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(4 * MIB), b""):
            h.update(block)
    return h.hexdigest()


def make_corpus(path: pathlib.Path, size_mib: int) -> None:
    if size_mib < 200:
        raise ValueError("corpus must be at least 200 MiB")
    rng = random.Random(0x71712D677A6970)
    total = size_mib * MIB
    section = total // 4
    tail = total - section * 4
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


def run_timed(name: str, cmd: list[str], output: pathlib.Path, env: dict[str, str]) -> tuple[int, float]:
    with output.open("wb") as f:
        start = time.perf_counter()
        done = subprocess.run(cmd, stdout=f, stderr=subprocess.PIPE, check=False, env=env)
        elapsed = time.perf_counter() - start
    if done.returncode:
        raise RuntimeError(f"{name} failed with {done.returncode}: {done.stderr.decode(errors='replace')}")
    return output.stat().st_size, elapsed


def verify(path: pathlib.Path, expected_sha: str, expected_size: int) -> None:
    h = hashlib.sha256()
    total = 0
    with gzip.open(path, "rb") as f:
        for block in iter(lambda: f.read(4 * MIB), b""):
            total += len(block)
            h.update(block)
    if total != expected_size or h.hexdigest() != expected_sha:
        raise RuntimeError(f"decoded output mismatch for {path.name}: {total} bytes, sha256 {h.hexdigest()}")


def python_compress() -> str:
    return """import sys,zlib\ni,o=sys.argv[1:]\nc=zlib.compressobj(6,zlib.DEFLATED,31)\nwith open(i,'rb') as a,open(o,'wb') as b:\n while True:\n  q=a.read(65535)\n  if not q: break\n  b.write(c.compress(q))\n b.write(c.flush())\n"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--size-mib", type=int, default=200)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--qq-bin", default=str(ROOT / "bin" / "qq"))
    ap.add_argument("--target", choices=("native", "x86_64-linux"), default="native")
    ap.add_argument("--flate2-rust-bin")
    ap.add_argument("--flate2-zng-bin")
    ap.add_argument("--keep", action="store_true", help="keep generated corpus and outputs")
    args = ap.parse_args()
    if args.size_mib < 200:
        ap.error("--size-mib must be at least 200")
    if args.runs < 1:
        ap.error("--runs must be positive")
    qq = pathlib.Path(args.qq_bin)
    if not qq.exists():
        ap.error(f"qq compiler not found at {qq}")
    temp = pathlib.Path(tempfile.mkdtemp(prefix="qq-gzip-"))
    corpus = temp / "mixed.bin"
    binary = temp / "qq-gzip"
    try:
        make_corpus(corpus, args.size_mib)
        expected_sha = digest_file(corpus)
        expected_size = corpus.stat().st_size
        child_env = {"PATH": os.environ.get("PATH", os.defpath), "QQ_STD": str(ROOT / "std")}
        if os.environ.get("CARGO_TARGET_DIR"):
            child_env["CARGO_TARGET_DIR"] = os.environ["CARGO_TARGET_DIR"]
        build = subprocess.run([str(qq), "build", "--release", "-O3", "-t", args.target, "-o", str(binary), str(APP)], capture_output=True, text=True, env=child_env)
        if build.returncode:
            raise RuntimeError(f"qq build failed: {build.stderr or build.stdout}")
        jobs = [
            ("qq-gzip", [str(binary), str(corpus), str(temp / "qq.gz")], temp / "qq.gz"),
            ("gzip -6", ["gzip", "-6", "-c", str(corpus)], temp / "gzip.gz"),
            ("python-zlib-6", [sys.executable, "-c", python_compress(), str(corpus), str(temp / "python.gz")], temp / "python.gz"),
        ]
        for label, executable in (("flate2-rust-backend", args.flate2_rust_bin), ("flate2-zlib-ng", args.flate2_zng_bin)):
            if executable:
                binary_path = pathlib.Path(executable)
                if not binary_path.exists():
                    ap.error(f"reference binary not found at {binary_path}")
                output = temp / f"{label}.gz"
                jobs.append((label, [str(binary_path), str(corpus), str(output)], output))
        print(f"input_bytes={expected_size} input_sha256={expected_sha}")
        backend = "C11+Clang" if args.target == "native" else "direct x86_64"
        print(f"qq={qq} backend={backend} python_zlib={zlib.ZLIB_VERSION} gzip={subprocess.run(['gzip','--version'],capture_output=True,text=True,env=child_env).stdout.splitlines()[0]}")
        measured = {name: [] for name, _, _ in jobs}
        sizes = {name: set() for name, _, _ in jobs}
        for round_no in range(args.runs):
            offset = round_no % len(jobs)
            order = jobs[offset:] + jobs[:offset]
            for name, cmd, output in order:
                size, elapsed = run_timed(name, cmd, output, child_env)
                verify(output, expected_sha, expected_size)
                measured[name].append(elapsed)
                sizes[name].add(size)
                print(f"round={round_no + 1} {name} output_bytes={size} wall_s={elapsed:.3f} verified=yes")
        for name, times in measured.items():
            if len(sizes[name]) != 1:
                raise RuntimeError(f"{name} output size varied across runs: {sorted(sizes[name])}")
            size = next(iter(sizes[name]))
            elapsed = statistics.median(times)
            mib_s = expected_size / MIB / elapsed
            ratio = size / expected_size
            print(f"median {name} output_bytes={size} ratio={ratio:.6f} wall_s={elapsed:.3f} MiB_s={mib_s:.2f} verified=all")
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
