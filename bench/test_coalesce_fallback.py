#!/usr/bin/env python3
"""Check coalescing fallback diagnostics in Stage 0 and Selfhost."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CONTROLS = """return_guard(x ?int) int:
 value=x else return 3
 value
fail_guard(x ?int) int!missing:
 value=x else fail missing
 value
fallback(x ?int) int: x ?? 0
nested(x ?int, c bool) int:
 x ?? (if c { return 3 } else { 0 })
break_guard(x ?uint) { for i..2 { value=x else break } }
continue_guard(x ?uint) { for i..2 { value=x else continue } }
"""
INVALID = (
    ("return_rhs", "read(x ?int) int:\n value=x ?? return 3\n value\n", 2, 13, "return"),
    ("fail_rhs", "read(x ?int) int!missing:\n value=x ?? fail missing\n value\n", 2, 13, "fail"),
    ("call_rhs", "_add(a,b int) int: a+b\nread(x ?int) int!missing:\n _add(x ?? fail missing, 1)\n", 3, 12, "fail"),
    ("operand_at_newline", "read(x ?int) int:\n value=x ?? return\n value\n", 2, 13, "return"),
    ("operand_at_comma", "_add(a,b int) int: a+b\nread(x ?int) int!missing:\n _add(x ?? fail, 1)\n", 3, 12, "fail"),
    ("operand_at_block", "read(x ?bool):\n if x ?? return:\n  return\n", 2, 10, "return"),
    ("operand_at_slice", "read(s str, x ?uint) str:\n s[x ?? return ..1]\n", 2, 9, "return"),
    ("break_in_call", "add(a,b uint) uint: a+b\nread(x ?uint):\n for i..2: _=add((x ?? break), 1)\n", 3, 24, "break"),
    ("continue_before_body", "read(x ?bool) { for i..2 { if x ?? continue { break } } }\n", 1, 36, "continue"),
)


def run(exe: Path, source: Path) -> tuple[int, dict]:
    result = subprocess.run(
        [str(exe), "check", "--json", str(source)],
        cwd=source.parent,
        env=dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1"),
        capture_output=True,
        text=True,
        timeout=25,
        check=False,
    )
    assert result.stdout, (exe, source.name, result.stderr)
    return result.returncode, json.loads(result.stdout)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    compilers = (args.qqc.resolve(), args.qq.resolve())
    with tempfile.TemporaryDirectory(prefix="qq-coalesce-fallback-") as raw:
        root = Path(raw)
        control = root / "controls.qq"
        control.write_text(CONTROLS, encoding="utf-8")
        for exe in compilers:
            rc, row = run(exe, control)
            assert rc == 0 and row.get("ok") is True, (exe, control.name, rc, row)
        for name, program, line, col, keyword in INVALID:
            source = root / f"{name}.qq"
            source.write_text(program, encoding="utf-8")
            for exe in compilers:
                rc, row = run(exe, source)
                errors = row.get("errors", [])
                case = (exe, name, rc, row)
                assert rc == 1 and row.get("ok") is False and len(errors) == 1, case
                error = errors[0]
                assert (error["code"], error["line"], error["col"]) == ("E010", line, col), case
                msg = error["msg"]
                assert "takes a value fallback" in msg and f"else {keyword}" in msg, case
    print("PASS coalescing fallback diagnostics")


if __name__ == "__main__":
    main()
