#!/usr/bin/env python3
"""Check that optional propagation in defer gets one local repair."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OPTIONAL = "maybe(x ?int) ?int: x\n"
FALLIBLE = "read() ?int!down: fail down\n"
HINT = "optional '?' cannot return 'none' from a 'defer' block (use '??' for a local fallback)"
CASES = (
    (OPTIONAL + "f(x ?int) int:\n defer: _=@maybe(x)?\n 0\n", HINT),
    (OPTIONAL + "f(x ?int) ?int:\n defer: _=@maybe(x)?\n 0\n", HINT),
    (FALLIBLE + "f() int:\n defer: _=@read()?\n 0\n", "'?' cannot exit a 'defer' block"),
    (OPTIONAL + "f(x ?int) int: @maybe(x)?\n",
     "'?' on '?int' can return 'none', but this function returns 'int'. Use '(opt ?? fallback)'"),
)
REPAIR = OPTIONAL + """check(x ?int, want int) uses panic:
 defer: assert((maybe(x) ?? 8)==want)

main() int uses panic:
 check(4,4)
 check(none,8)
 0
"""


def check(tool, work):
    source = work / "main.qq"
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1", QQ_CACHE=str(work / "cache"))

    def run(*flags):
        return subprocess.run([tool, *flags, source.name], cwd=work, env=settings,
                              capture_output=True, text=True, timeout=20)

    for marked, message in CASES:
        offset = marked.index("@")
        line = marked.count("\n", 0, offset) + 1
        col = offset - marked.rfind("\n", 0, offset)
        source.write_text(marked.replace("@", ""), encoding="utf-8")
        result = run("check", "--json")
        report = json.loads(result.stdout)
        found = [(d["code"], d["file"], d["line"], d["col"], d["msg"]) for d in report["errors"]]
        assert result.returncode == 1 and report["ok"] is False, (tool, result)
        assert found == [("E116", source.name, line, col, message)], (tool, marked, found)

    source.write_text(REPAIR, encoding="utf-8")
    result = run("run", "-t", "native")
    assert result.returncode == 0 and not result.stdout and not result.stderr, (tool, result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-defer-try-") as tmp:
        for tool in (args.qqc, args.qq):
            check(tool.resolve(), Path(tmp))
    print("PASS one optional defer diagnostic, valid fallback and propagation controls in both compilers")
