#!/usr/bin/env python3
"""Check the optional match repair and keep independent errors visible."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HINT = "cannot match optional '?int' with a variant pattern (use 'if value = optional:' and handle 'none' with 'else:')"
STMT = "read(x ?int) int:\n match x:\n  @some(v): return v\n  _: return 0\n"
VALUE = "read(x ?int) int:\n y=match x { @some(v): v, _: 0 }\n y\n"
REPAIR = """read(x ?int) int:
 if v=x: return v
 else: return 0

enum Result: some(int), other(int), empty
pick(r Result) int:
 match r:
  some(v) | other(v): return v
  empty: return 0

main() int uses panic:
 assert(read(7)==7 && read(none)==0)
 assert(pick(.some(9))==9 && pick(.other(6))==6 && pick(.empty)==0)
 0
"""


def site(text, marker):
    offset = text.index(marker)
    return text.count("\n", 0, offset) + 1, offset - text.rfind("\n", 0, offset)


def check(tool, work):
    source = work / "main.qq"
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1", QQ_CACHE=str(work / "cache"))

    def run(*flags):
        return subprocess.run([tool, *flags, source.name], cwd=work, env=settings,
                              capture_output=True, text=True, timeout=20)

    alternatives = ("some(v)", "Some(v)", "some(v) | Some(v)",
                    "Present(v) | some(v)", "some(v) | Present(v)", "_ | some(v)")
    invalid = (STMT, *(VALUE.replace("some(v)", arm) for arm in alternatives),
               STMT.replace("return v", "return @missing"))
    for text in invalid:
        line, col = site(text, "@")
        rows = [("E107", line, col, HINT)]
        if "@missing" in text:
            other = text.replace("@", "", 1)
            rows.append(("E108", *site(other, "@missing"), "undefined identifier 'missing'"))
        source.write_text(text.replace("@", ""), encoding="utf-8")
        result = run("check", "--json")
        report = json.loads(result.stdout)
        found = [(d["code"], d["line"], d["col"], d["msg"]) for d in report["errors"]]
        assert result.returncode == 1 and report["ok"] is False and found == rows, (tool, text, found)
        assert all(d["file"] == source.name for d in report["errors"]), (tool, report)

    source.write_text(REPAIR, encoding="utf-8")
    result = run("run", "-t", "native")
    assert result.returncode == 0 and not result.stdout and not result.stderr, (tool, result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-optional-pattern-") as tmp:
        for tool in (args.qqc, args.qq):
            check(tool.resolve(), Path(tmp))
    print("PASS optional match statement, value and OR diagnostics, independent error and repair in both compilers")
