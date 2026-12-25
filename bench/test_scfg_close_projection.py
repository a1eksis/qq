#!/usr/bin/env python3
"""Pair-check direct and dereferenced pointer close invalidation in both compilers."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = '''import std/str
f_direct() uint uses alloc:
 b=str.buf_from("owner")
 v=b.as_str()
 b.close()
 v.len
f_one() uint uses alloc:
 b=str.buf_from("owner")
 v=b.as_str()
 p=&b
 p.close()
 v.len
f_one_deref() uint uses alloc:
 b=str.buf_from("owner")
 v=b.as_str()
 p=&b
 (*p).close()
 v.len
f_two() uint uses alloc:
 b=str.buf_from("owner")
 v=b.as_str()
 p=&b
 q=&p
 (*q).close()
 v.len
f_three() uint uses alloc:
 b=str.buf_from("owner")
 v=b.as_str()
 p=&b
 q=&p
 r=&q
 (**r).close()
 v.len
'''
EXPECTED_LINES = (6, 12, 18, 25, 33)


def check(binary: Path, source_path: Path) -> tuple[tuple[str, int], ...]:
    result = subprocess.run(
        [str(binary), "check", "--json", "--safety-cfg-cutover", str(source_path.relative_to(ROOT))],
        cwd=ROOT,
        env=dict(os.environ, QQ_STD=str(ROOT / "std")),
        timeout=60,
        text=True,
        capture_output=True,
    )
    assert result.returncode in (0, 1), (binary, result.stderr)
    data = json.loads(result.stdout)
    assert data["ok"] == (result.returncode == 0), data
    report = data["safety_cfg_cutover"]
    assert report["complete"] and report["summaries_converged"], report
    assert report["fns_checked"] == report["fns_eligible"] and not report["fns_failed"], report
    local = []
    for error in data.get("errors", []):
        path = Path(error["file"])
        if not path.is_absolute():
            path = ROOT / path
        if path.resolve() == source_path.resolve():
            local.append((error["code"], error["line"]))
    return tuple(sorted(local))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--selfhost", type=Path, required=True)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if os.path.samefile(*binaries):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    expected = tuple(sorted(("E130", line) for line in EXPECTED_LINES))
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="scfg_close_", dir=ROOT / "target") as directory:
        source_path = Path(directory) / "close_projection.qq"
        source_path.write_text(SOURCE)
        reports = tuple(check(binary, source_path) for binary in binaries)
        assert reports == (expected, expected), (reports, expected)
    print(f"Pointer close projections {len(expected)}/{len(expected)} paired cases passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
