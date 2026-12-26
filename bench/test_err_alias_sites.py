#!/usr/bin/env python3
"""Run the error-alias source span fixtures with both compilers."""

from test_queued_qq_fixtures import run_fixture

if __name__ == "__main__":
    cases = {"selfhost/tests/err_alias_sites.qq": (
        "error alias sites keep source token addresses and file ids",
        "restoring a parser mark preserves only earlier alias sites",
    )}
    runs = (("Stage 0 native", "qqc", "native", False),
            ("Selfhost native", "qq", "native", False))
    raise SystemExit(run_fixture("err_alias_sites", cases, runs))
