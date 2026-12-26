#!/usr/bin/env python3
"""Check the optional payload repair at type mismatches."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HINT = " (use '??' for a fallback or bind the value with 'if value = opt:')"
OPTIONAL = "maybe() ?uint: none\n"
TAKE = "take(x uint) uint: x\n"
CASES = (
    (OPTIONAL + TAKE + "main() uint: take(@maybe())\n", "uint", "?uint", True),
    (OPTIONAL + "main() uint:\n return @maybe()\n", "uint", "?uint", True),
    (OPTIONAL + "main() uint:\n @x uint=maybe()\n x\n", "uint", "?uint", True),
    ("read(x ?word) uint: @x\n", "uint", "?word", True),
    ("read(x ?uint) byte: @x\n", "byte", "?uint", False),
    ("read(x ?str) uint: @x\n", "uint", "?str", False),
    ("read(x ?str) ?uint: @x\n", "?uint", "?str", False),
)
REPAIRS = """maybe(present bool) ?word:
 if present: return 4
 none
take(x uint) uint: x
fallback(present bool) uint: take(maybe(present) ?? 8)
checked(present bool) uint:
 if x=maybe(present): return take(x)
 8

main() int uses panic:
 assert(fallback(true)==4 && fallback(false)==8)
 assert(checked(true)==4 && checked(false)==8)
 0
"""


def check(tool, work):
    source = work / "main.qq"
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1", QQ_CACHE=str(work / "cache"))

    def run(*flags):
        return subprocess.run([tool, *flags, source.name], cwd=work, env=settings,
                              capture_output=True, text=True, timeout=20)

    for marked, want, got, hinted in CASES:
        offset = marked.index("@")
        line = marked.count("\n", 0, offset) + 1
        column = offset - marked.rfind("\n", 0, offset)
        source.write_text(marked.replace("@", ""))
        result = run("check", "--json")
        report = json.loads(result.stdout)
        message = f"type mismatch: expected '{want}', got '{got}'" + (HINT if hinted else "")
        rows = [(e["code"], e["file"], e["line"], e["col"], e["msg"]) for e in report["errors"]]
        assert result.returncode == 1 and report["ok"] is False, (tool, result)
        assert rows == [("E116", source.name, line, column, message)], (tool, source.read_text(), rows)
    source.write_text(REPAIRS)
    result = run("run", "-t", "native")
    assert result.returncode == 0 and not result.stdout and not result.stderr, (tool, result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-optional-hint-") as tmp:
        for tool in (args.qqc, args.qq):
            check(tool.resolve(), Path(tmp))
    print("PASS four optional payload hints, three mismatch controls and both repairs in each compiler")
