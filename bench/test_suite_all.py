#!/usr/bin/env python3
"""Exercise single-compiler result checks without timing a real program."""

import io
import tempfile
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

import suite_all


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="qq-suite-") as directory:
        def probe(prefix, stdout):
            # Give every repetition the same answer, including the warmup.
            with patch.object(suite_all, "run", return_value=SimpleNamespace(stdout=stdout)), \
                    patch.object(suite_all, "_make_archive_fixtures", return_value=("", "")), \
                    redirect_stdout(io.StringIO()) as out:
                suite_all.run_stdlib(directory, [("qq", "qq")], 2, 1, [prefix])
            return out.getvalue()

        for prefix, output in (
            ("str.find", "1000\n0\n"),
            ("str.find", " 1000\n16777200\n"),
            ("json.validate", "1000\n0\n4110687\n"),
            ("json.validate", "1000\n4110687\n1\n"),
            ("sort.sort_u64 equal", "1000\n0\n424242\n"),
            ("sync.par_for", "1000\n42\n"),
            ("sync.par_for", "1000\n8042562869302166870\n"),
        ):
            try:
                probe(prefix, output)
            except (AssertionError, RuntimeError):
                continue
            raise RuntimeError(f"accepted invalid {prefix} output {output!r}")

        if "`16777200`" not in probe("str.find", "1000\n16777200\n"):
            raise RuntimeError("rejected an exact benchmark result")
        if "`8042562869302166871`" not in probe(
            "sync.par_for", "1000\n8042562869302166871\n"
        ):
            raise RuntimeError("rejected an exact parallel result")

        cases = suite_all._stdlib_sources("", "")
        if len(cases) != 24:
            raise RuntimeError(f"expected 24 stdlib cases, found {len(cases)}")
        for name, _bytes, _source, _args, _module, *expected in cases:
            if not expected:
                raise RuntimeError(f"missing expected result for {name}")
            output = "1\n" + "\n".join(map(str, expected)) + "\n"
            with patch.object(suite_all, "run", return_value=SimpleNamespace(stdout=output)):
                suite_all._bench_timed_bin("fixture", [], 1, 0, expected)
    print("PASS stdlib benchmark results and framing (24 cases)")


if __name__ == "__main__":
    main()
