#!/usr/bin/env python3
"""Run the self-hosted differential and WebAssembly checks on macOS ARM64 and Linux x64."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
FOCUS = ["tests/qq/features.qq", "tests/qq/closures.qq", "tests/qq/aggregate_fields.qq"]


def jobs(qq, target):
    files = ["examples/dylib_math.qq", "examples/ledger.qq"]
    if (ROOT / "examples/frames.qq").is_file():
        files.append("examples/frames.qq")
    for directory in ("tests/qq", "selfhost/tests"):
        found = list((ROOT / directory).glob("*.qq"))
        if not found:
            raise ValueError(f"no test files in {directory}")
        files.extend(str(path.relative_to(ROOT)) for path in found)

    # Start compiler imports and large inputs early to keep workers busy.
    files.sort(key=lambda f: (not f.startswith("selfhost/"), -(ROOT / f).stat().st_size, f))
    for source in files:
        # The math fixture links C functions unavailable to standalone Linux binaries.
        backend = "native" if target == "x86_64-linux" and source == "selfhost/tests/wasm_math_imports.qq" else target
        yield source, [qq, "d", "-t", backend, source]

    yield f"{target}-focus", [qq, "d", "-t", target, "--release", *FOCUS]
    yield "wasm32-focus", [qq, "t", "-t", "wasm32", "--release", *FOCUS]
    for mode, flags in (("dev", []), ("rel", ["--release"])):
        yield f"wasm-par-{mode}", [qq, "run", "-t", "wasm32", *flags, "tests/wasm_par_start.qq"]
    yield "wasm-abi", [sys.executable, "-B", "bench/wasm_abi.py", "--web", "--target", target, "--qq", qq]
    yield "web-bindings", [sys.executable, "-B", "bench/web_features.py", "--node-only", "--qq", qq]


def run_one(job):
    label, cmd = job
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"), PYTHONOPTIMIZE="0")
    try:
        result = subprocess.run(cmd, cwd=ROOT, env=settings, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=180)
    except subprocess.TimeoutExpired as error:
        output = (error.stdout or b"").decode(errors="replace")
        return label, 124, f"{output}\ntimed out after {error.timeout}s"
    except OSError as error:
        return label, 1, str(error)
    output = result.stdout.strip()
    if result.returncode == 0:
        if cmd[1] in ("d", "t"):
            summary = re.fullmatch(r"ok ([0-9]+)", output.rsplit("\n", 1)[-1])
            if not summary:
                return label, 1, f"missing clean test summary\n{output}"
            sources = [ROOT / arg for arg in cmd[2:]
                       if arg.endswith(".qq") and (ROOT / arg).is_file()]
            expected = sum(len(re.findall(r'^test\s+"', path.read_text(encoding="utf-8"), re.MULTILINE))
                           for path in sources)
            if int(summary.group(1)) != expected:
                return label, 1, f"expected {expected} inline tests, got {summary.group(1)}\n{output}"
        if label in ("wasm-abi", "web-bindings") and not output:
            return label, 1, "missing check output"
    return label, result.returncode, output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--target", required=True, choices=("aarch64", "x86_64-linux"))
    args = parser.parse_args()
    workers = max(1, min(os.cpu_count() or 3, 6))
    failed = total = without_inline_tests = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for label, rc, output in pool.map(run_one, jobs(str(args.qq.resolve()), args.target)):
            total += 1
            if rc:
                failed += 1
                print(f"FAIL {label} (exit {rc})\n{output}", file=sys.stderr)
            elif output:
                without_inline_tests += int(label.endswith(".qq") and output == "ok 0")
                print(f"  {label}: {output}")
    if without_inline_tests:
        print(f"Source files without inline tests: {without_inline_tests}")
    print(f"{total - failed}/{total} differential and focus jobs passed ({workers} workers)")
    return int(failed != 0)


if __name__ == "__main__":
    sys.exit(main())
