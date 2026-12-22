#!/usr/bin/env python3
"""Compare flexgrep and ripgrep on the same generated literal-search corpus."""

from __future__ import annotations

import argparse
import pathlib
import shutil
import statistics
import subprocess
import tempfile
import time


def run(command: list[str], cwd: pathlib.Path) -> tuple[int, str]:
    start = time.perf_counter_ns()
    proc = subprocess.run(command, cwd=cwd, text=True, capture_output=True)
    elapsed = time.perf_counter_ns() - start
    if proc.returncode != 0:
        raise RuntimeError(f"{command[0]} failed ({proc.returncode}): {proc.stderr}")
    return elapsed, proc.stdout


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=pathlib.Path, default=pathlib.Path("target/flexgrep"))
    parser.add_argument("--runs", type=int, default=9)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be at least 1")
    binary = args.binary.resolve()
    rg = shutil.which("rg")
    if not binary.is_file() or not rg:
        parser.error("build target/flexgrep and install ripgrep first")

    with tempfile.TemporaryDirectory(prefix="qq-flexgrep-bench-") as temp:
        root = pathlib.Path(temp)
        corpus = root / "corpus"
        corpus.mkdir()
        file_count = 64
        lines_per_file = 4096
        for file_index in range(file_count):
            rows = []
            for line_index in range(lines_per_file):
                marker = "needle" if (line_index + file_index * 13) % 17 == 0 else "ordinary"
                rows.append(f"file={file_index:02d} line={line_index:04d} token={marker} payload=abcdefghij\n")
            (corpus / f"part-{file_index:02d}.txt").write_text("".join(rows), encoding="utf-8")
        (corpus / "binary.bin").write_bytes(b"needle\x00not text\n")

        qq = [str(binary), "--count", "needle", "corpus"]
        ref = [rg, "--count", "--no-heading", "--color", "never", "--fixed-strings", "needle", "corpus"]
        _, qq_out = run(qq, root)
        _, rg_out = run(ref, root)
        normalized_rg = "".join(
            line + "\n"
            for line in sorted(line.removeprefix("corpus/") for line in rg_out.splitlines())
        )
        normalized_qq = "".join(sorted(qq_out.splitlines(keepends=True)))
        if normalized_qq != normalized_rg:
            raise SystemExit(
                "FAIL: counts differ between flexgrep and ripgrep\n"
                f"flexgrep:\n{normalized_qq}ripgrep:\n{normalized_rg}"
            )

        qq_regex = run([str(binary), "--regex", "needle", "corpus"], root)[1]
        rg_regex = run([rg, "--line-number", "--no-heading", "--color", "never", "needle", "corpus"], root)[1]
        normalized_qq_regex = sorted(
            f"{path.removeprefix('corpus/')}:{line}:{text}"
            for path, line, _column, text in (row.split(":", 3) for row in qq_regex.splitlines())
        )
        normalized_rg_regex = sorted(
            row.removeprefix("corpus/") for row in rg_regex.splitlines()
        )
        if normalized_qq_regex != normalized_rg_regex:
            raise SystemExit(
                "FAIL: regex records differ between flexgrep and ripgrep\n"
                f"flexgrep:\n{normalized_qq_regex[:3]}...\nripgrep:\n{normalized_rg_regex[:3]}..."
            )

        qq_files = run([str(binary), "--files-with-matches", "needle", "corpus"], root)[1]
        rg_files = run([rg, "--files-with-matches", "--color", "never", "needle", "corpus"], root)[1]
        normalized_qq_files = sorted(row.removeprefix("corpus/") for row in qq_files.splitlines())
        normalized_rg_files = sorted(row.removeprefix("corpus/") for row in rg_files.splitlines())
        if normalized_qq_files != normalized_rg_files:
            raise SystemExit(
                "FAIL: matching-file records differ between flexgrep and ripgrep\n"
                f"flexgrep:\n{normalized_qq_files[:3]}...\nripgrep:\n{normalized_rg_files[:3]}..."
            )

        qq_times: list[float] = []
        rg_times: list[float] = []
        for run_index in range(args.runs):
            pair = ((qq, ref) if run_index % 2 == 0 else (ref, qq))
            for command in pair:
                elapsed = run(command, root)[0] / 1e6
                (qq_times if command is qq else rg_times).append(elapsed)
        qq_med = statistics.median(qq_times)
        rg_med = statistics.median(rg_times)
        print(f"PASS literal counts, regex records, and matching-file records for {file_count * lines_per_file} text lines plus one binary file")
        print(f"flexgrep median {qq_med:.3f} ms across {args.runs} runs")
        print(f"ripgrep median {rg_med:.3f} ms across {args.runs} runs")
        print(f"ratio flexgrep/ripgrep {qq_med / rg_med:.2f}x")
        print("Includes process startup, filesystem cache is warm, and compilation is excluded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
