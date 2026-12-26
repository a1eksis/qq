#!/usr/bin/env python3
"""Check recovery and repair advice for void error payloads with both compilers."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VOID = "an error payload cannot be void"
BARE = f"{VOID}. Use the bare tag"
INFER = f"{VOID}. Supply a value or use a bare tag consistently"
NOOP = "noop(): return\n"

BAD = (
    ("typed", """read() uint!bad(uint): fail bad(noop())""",
     [("E116", 2, 33, f"{VOID}. Supply a value of type 'uint'")]),
    ("guard", """type Read=bad(byte)
read(n ?uint) uint!Read: n else fail bad(noop())""",
     [("E116", 3, 42, f"{VOID}. Supply a value of type 'byte'")]),
    ("bare", """read() uint!bad: fail bad(noop())""", [("E116", 2, 27, BARE)]),
    ("inferred", """!read(use_void bool) uint:
 if use_void: fail bad(noop())
 fail bad(1)""", [("E116", 3, 24, INFER)]),
    ("later-conflict", """!read(n uint) uint:
 if n==0: fail bad(noop())
 if n==1: fail bad(1)
 fail bad(true)""", [
        ("E116", 3, 20, INFER),
        ("E116", 5, 2, "error 'bad(bool)' conflicts with 'bad(uint)' at main.qq:4. Use a different tag or remap the error in a handler"),
    ]),
    ("undeclared", """read() uint!gone: fail bad(noop())""", [
        ("E116", 2, 28, INFER),
        ("E104", 2, 1, "function 'read' raises undeclared error(s): bad"),
    ]),
    ("invalid-declaration", """read() uint!bad(void): fail bad(noop())""",
     [("E116", 2, 13, "an error payload cannot be void, use the bare tag"), ("E116", 2, 33, VOID)]),
    ("unknown-type", "read() uint!bad(?Missing): fail bad(noop())",
     [("E102", 2, 13, "unknown type 'Missing'"), ("E116", 2, 37, VOID)]),
)
REPAIRED = """type Read=bad(byte)
read(n ?uint) uint!Read: n else fail bad(1)
bare() uint!bad: fail bad
"""


def check(exe, source):
    completed = subprocess.run(
        [str(exe), "check", "--json", source.name],
        cwd=source.parent,
        env=dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1", TMPDIR=str(source.parent)),
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    result = json.loads(completed.stdout)
    errors = [(e["code"], e["line"], e["col"], e["msg"]) for e in result.get("errors", [])]
    fixes = [(e["code"], e["fix"]["new"]) for e in result.get("errors", []) if e.get("fix")]
    return completed.returncode, result["ok"], errors, fixes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    compilers = (args.qqc.resolve(), args.qq.resolve())
    with tempfile.TemporaryDirectory(prefix="qq-void-error-payload-") as tmp:
        case = Path(tmp) / "main.qq"
        for name, program, diagnostics in BAD:
            case.write_text(NOOP + program + "\n", encoding="utf-8")
            for exe in compilers:
                actual = check(exe, case)
                assert actual == (1, False, diagnostics, []), (exe, name, actual, diagnostics)
        case.write_text(NOOP + "read() uint!gone: fail bad(1)\n", encoding="utf-8")
        for exe in compilers:
            actual = check(exe, case)
            expected = [("E104", 2, 1, "function 'read' raises undeclared error(s): bad(uint)")]
            assert actual == (1, False, expected, [("E104", "|bad(uint)")]), (exe, actual)
        case.write_text(REPAIRED, encoding="utf-8")
        for exe in compilers:
            actual = check(exe, case)
            assert actual == (0, True, [], []), (exe, actual)
    print("Void error-payload recovery and repairs agree")


if __name__ == "__main__":
    main()
