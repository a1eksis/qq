#!/usr/bin/env python3
"""Check HTTP-over-TLS EOF and pipelining with independent compilers."""
from test_queued_qq_fixtures import run_fixture

CASES = {
    "tests/qq/http_tls_eof.qq": (
        "TLS HTTP reports clean EOF before request bytes",
        "TLS HTTP reports EOF in a partial request as badhttp",
    ),
    "tests/qq/http_tls_pipeline.qq": ("TLS HTTP reads preserve a coalesced next request",),
}

# The differential CI step already runs these cases on Selfhost native and x64.
RUNS = (
    ("Stage 0 native", "qqc", "native", False),
    ("Selfhost strict interp", "qq", "interp", True),
    ("Selfhost AArch64 QEMU", "qq", "aarch64-linux", False),
)

if __name__ == "__main__":
    raise SystemExit(run_fixture("http_tls", CASES, RUNS))
