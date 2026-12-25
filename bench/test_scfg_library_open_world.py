#!/usr/bin/env python3
"""Check that library mode opens interface summaries even when main is present."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """import std/str
iface Worker:
 touch(p *str.Buf) uint
struct Reader: n uint
Reader.touch(p *str.Buf) uint: p.len + n
check(w Worker, p *str.Buf) uint:
 v = p.as_str()
 _ = w.touch(p)
 v.len
main() int: 0
"""
BOXED_SOURCE = """import std/str
iface Worker:
 touch(p *str.Buf) uint
struct Reader: n uint
Reader.touch(p *str.Buf) uint: p.len + n
check_boxed(p *str.Buf) uint:
 reader = Reader{1}
 v = p.as_str()
 _ = (&reader as Worker).touch(p)
 v.len
main() int: 0
"""


def run(binary, fixture, library, expect_e130):
    command = [str(binary), "check", "--json", "--safety-cfg-cutover"]
    if library:
        command.append("--library")
    command.append(str(fixture))
    process = subprocess.run(command, cwd=ROOT,
                             env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                             capture_output=True, text=True, timeout=60)
    try:
        data = json.loads(process.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(f"{binary} returned invalid JSON: {process.stderr}") from error
    report = data.get("safety_cfg_cutover")
    if (not isinstance(report, dict) or report.get("summaries_converged") is not True
            or report.get("complete") is not True or report.get("fns_failed") != 0
            or report.get("fns_unconverged") != 0):
        raise RuntimeError(f"{binary} did not complete converged SCFG analysis")
    codes = [row["code"] for row in data.get("errors", [])
             if Path(row["file"]).resolve() == fixture.resolve()]
    expected = ["E130"] if expect_e130 else []
    if codes != expected:
        raise RuntimeError(f"{binary} library={library} produced {codes}, expected E130={expect_e130}")
    return codes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", required=True, type=Path)
    parser.add_argument("--selfhost", required=True, type=Path)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    for binary in binaries:
        if not binary.is_file():
            parser.error(f"compiler binary not found: {binary}")
    with tempfile.TemporaryDirectory(prefix="scfg_library_") as folder:
        cases = (("dynamic_closed", SOURCE, False, False),
                 ("dynamic_library", SOURCE, True, True),
                 ("boxed_library", BOXED_SOURCE, True, False))
        for name, source, library, expect_e130 in cases:
            fixture = Path(folder) / f"{name}.qq"
            fixture.write_text(source, encoding="utf-8")
            results = [run(binary, fixture, library, expect_e130) for binary in binaries]
            if results[0] != results[1]:
                raise RuntimeError(f"Stage 0 and Selfhost diagnostics differ: {results}")
            print(f"{name}: Stage 0 and Selfhost agree, diagnostics={results[0]}")


if __name__ == "__main__":
    main()
