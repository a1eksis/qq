#!/usr/bin/env python3
"""Check catch-arm expression boundaries with both compilers."""

from test_queued_qq_fixtures import run_fixture

if __name__ == "__main__":
    cases = {"tests/qq/catch_dedent_tuple.qq": (
        "a dedented tuple follows the last catch arm",
        "catch field chains, indexes and braced calls still work",
    )}
    runs = (("Stage 0 interp", "qqc", "interp", False),
            ("Selfhost strict interp", "qq", "interp", True))
    raise SystemExit(run_fixture("catch_dedent_tuple", cases, runs))
