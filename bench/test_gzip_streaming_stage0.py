#!/usr/bin/env python3
"""Run deep gzip streaming fixtures through Stage 0 and Selfhost x86_64."""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
import sys

from test_stdlib_inline import check

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ("tests/qq/gzip_dynamic.qq", "tests/qq/gzip_verify.qq", "std/_gzip_dynamic.qq")
EXPECTED = Counter({
    ("std/_gzip_dynamic.qq", "length-limited canonical Huffman code construction"): 1,
    ("std/_gzip_dynamic.qq", "RFC 1951 maps lengths 257 and 258 to symbols 284 and 285"): 1,
    ("std/_gzip_dynamic.qq", "full-window suffix lookup finds runs hidden by repeated prefixes"): 1,
    ("std/_gzip_dynamic.qq", "gzip rare position rebase keeps active and stale hash references valid"): 1,
    ("std/_gzip_dynamic.qq", "gzip rebase keeps a live hash-chain link searchable"): 1,
    ("std/_gzip_dynamic.qq", "gzip table growth rebuilds a live upper-bucket chain across ring wrap"): 1,
    ("std/_gzip_dynamic.qq", "gzip table growth follows collisions only before the final block"): 1,
    ("tests/qq/gzip_dynamic.qq", "dynamic Huffman level profiles pass the independent decoder"): 1,
    ("tests/qq/gzip_dynamic.qq", "one-shot gzip uses dynamic Huffman and retains a one-byte final block"): 1,
    ("tests/qq/gzip_dynamic.qq", "streaming gzip retains history at level 1"): 1,
    ("tests/qq/gzip_dynamic.qq", "streaming gzip retains history at level 6"): 1,
    ("tests/qq/gzip_dynamic.qq", "streaming gzip retains history at level 9"): 1,
    ("tests/qq/gzip_dynamic.qq", "streaming dynamic block hashes matches across the history boundary"): 1,
    ("tests/qq/gzip_dynamic.qq", "dynamic RFC 1951 chunks and concatenated RFC 1952 members decode"): 1,
    ("tests/qq/gzip_dynamic.qq", "level profiles avoid dynamic coding for seeded high-entropy input"): 1,
    ("tests/qq/gzip_dynamic.qq", "level profiles affect inputs above the fixed chunk size"): 1,
    ("tests/qq/gzip_dynamic.qq", "lazy match emits only one current-position chain link"): 1,
    ("tests/qq/gzip_dynamic.qq", "lazy lookahead includes the current position for a longer overlap"): 1,
    ("tests/qq/gzip_verify.qq", "gzip verifier enforces a single budget across members and resets match history"): 1,
    ("tests/qq/gzip_verify.qq", "gzip verifier checks optional fields and a split header checksum"): 1,
    ("tests/qq/gzip_verify.qq", "gzip verifier retains all 32768 history bytes across stored and fixed blocks"): 1,
    ("tests/qq/gzip_verify.qq", "gzip verifier resumes inside one dynamic block through multiple output flushes"): 1,
    ("tests/qq/gzip_verify.qq", "gzip verifier preserves partial literal bits at input refill and then aligns a stored block"): 1,
    ("std/_gzip_dynamic.qq", "gzip match length covers each byte around word boundaries"): 1,
})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    check(args.qqc, "native", False, SOURCES, EXPECTED)
    check(args.qq, "x86_64-linux", False, SOURCES, EXPECTED)
    count = sum(EXPECTED.values())
    print(f"PASS Stage 0 native C11 and Selfhost x86_64 {count} gzip streaming cases", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"FAIL {error}", file=sys.stderr)
        raise SystemExit(1)
