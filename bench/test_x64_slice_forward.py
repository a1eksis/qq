#!/usr/bin/env python3
"""Verify direct x64 exact-type slice forwarding, aliases, and range checks."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from direct_host import direct_runner

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """mut trace uint = 0

mark(n uint) uint uses state:
 trace = trace * 10 + n
 n

combine(a []uint, p, q, r, s, t, u uint) uint uses state:
 trace = trace * 10 + 3
 a[0] += p + q + r + s + t + u
 a[0] * 100 + a[1] * 10 + a.len

forward(a []uint) uint uses state:
 old = a[0]
 got = combine(u=mark(1), a=a, t=5, s=4, r=3, q=2, p=mark(2))
 old * 100000 + a[0] * 10000 + got

pair(left []uint, right []uint) uint:
 left[1] += 5
 right[0] * 100 + left.len * 10 + right.len

forward_pair(a, b []uint) uint:
 v = pair(right=b, left=a)
 v + b[0]

head(a []uint) uint:
 if a.len == 0: return 0
 a[0] * 100 + a.len

forward_empty(a []uint) uint: head(a)

consume(a []uint, p, q, r, s, t, u uint) uint:
 a[0] + p + q + r + s + t + u

forward_only(a []uint) uint:
 consume(a, 1, 2, 3, 4, 5, 6)

pair_const(a const []uint, b const []uint) uint:
 a[0] * 100 + b[0]

forward_alias(a const []uint) uint:
 pair_const(a, a)

consume_tail(p, q, r, s, t, u uint, a []uint) uint:
 a[0] * 100 + p + q + r + s + t + u

forward_tail(a []uint) uint:
 consume_tail(a=a, u=6, t=5, s=4, r=3, q=2, p=1)

forward_len(a []uint) uint:
 n = a.len
 n * 10 + head(a)

advance(p *[]uint):
 *p = (*p)[1..]

via_address(a []uint) uint:
 prior = head(a)
 advance(&a)
 prior * 10000 + head(a)

via_rebind(a []uint) uint:
 prior = head(a)
 a = a[1..]
 prior * 10000 + head(a)

checked_forward(a []uint, n uint) uint:
 head(a) + a[n]

main() uses io state:
 a uint[4] = [11, 22, 33, 44]
 print_u(forward(a[..]))
 print_u(trace)
 b uint[3] = [55, 66, 77]
 print_u(forward_pair(a[..3], b[..]))
 print_u(a[1])
 print_u(forward_empty(a[..0]))
 print_u(forward_only(a[..]))
 print_u(forward_alias(a[..]))
 print_u(forward_tail(a[..]))
 print_u(forward_len(a[..]))
 print_u(via_address(a[..]))
 print_u(via_rebind(a[..]))
 print_u(checked_forward(a[..], args_len() * 2))
"""
EXPECTED = b"1383024\n123\n5588\n27\n0\n49\n2828\n2821\n2844\n28042703\n28042703\n2837\n"


def check(qq: Path, root: Path) -> None:
    runner = direct_runner("x86_64-linux", ROOT)
    if runner is None:
        print("SKIP x86-64 slice forwarding requires native Linux x86-64 or blink")
        return
    env = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1")
    source = root / "slice_forward.qq"
    exe = root / "slice_forward"
    receipt = root / "receipt.json"
    source.write_text(SOURCE, encoding="utf-8")
    subprocess.run([str(qq), "build", "--release", "--verify-output", "-t", "x86_64-linux",
                    "--receipt", str(receipt), "-o", str(exe), str(source)],
                   env=env, check=True, timeout=60)
    result = subprocess.run([*runner, str(exe)], env=env, capture_output=True, timeout=10)
    if result.returncode or result.stdout != EXPECTED or result.stderr:
        raise AssertionError((result.returncode, result.stdout, result.stderr))
    bounds = subprocess.run([*runner, str(exe), "one-past"], env=env, capture_output=True, timeout=10)
    if bounds.returncode != 1 or bounds.stdout != EXPECTED.rsplit(b"\n", 2)[0] + b"\n":
        raise AssertionError((bounds.returncode, bounds.stdout, bounds.stderr))
    if b"qq trap 0x05" not in bounds.stderr:
        raise AssertionError(bounds.stderr)
    verified = json.loads(receipt.read_text(encoding="utf-8"))
    if not verified.get("backend_verified") or verified.get("artifact_sha256") != hashlib.sha256(exe.read_bytes()).hexdigest():
        raise AssertionError(verified)
    print(f"PASS x64 slice forwarding verified {verified['verified_instructions']} instructions")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_x64_slice_forward_") as temp:
        check(args.qq.resolve(), Path(temp))
