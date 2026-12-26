#!/usr/bin/env python3
"""Check where an interface method gets an effect its contract excludes."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MAIN = """import part
main() uses io:
 b=part.Book{9}
 assert(part.read(&b)==9)
 assert(part.read(&b)==9)
"""
DIRECT = """iface Meter: value() uint
struct Book: n uint
pkg Book.value() uint:
 print_u(n)
 n
read(x Meter) uint: x.value()
"""
GENERIC = """iface Meter: value() uint
struct Book<T>: n T
_log(n uint): print_u(n)
pkg Book<T>.value() uint:
 _log(9)
 9
read(x Meter) uint: x.value()
"""
CLEANUP = """iface Meter: value() uint
struct Receipt: n uint
Receipt.close() uses io: print_u(n)
struct Book<T>: n T
pkg Book<T>.value() uint:
 r=Receipt{9}
 9
read(x Meter) uint: x.value()
"""
DECLARED = DIRECT.replace("pkg Book.value() uint:\n print_u(n)\n n", "Book.value() uint uses io: n")
ALLOWED = DIRECT.replace("iface Meter: value() uint", "iface Meter: value() uint uses io").replace(
    "read(x Meter) uint:", "read(x Meter) uint uses io:")
PRINT = "calling builtin 'print_u' requires io"


def check(tool, folder):
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1", QQ_CACHE=str(folder / "cache"))

    def run(source, module, *flags, nested=False):
        (folder / "main.qq").write_text(source, encoding="utf-8")
        name = "team/part.qq" if nested else "part.qq"
        (folder / name).parent.mkdir(exist_ok=True)
        (folder / name).write_text(module, encoding="utf-8")
        return subprocess.run([tool, "check", *flags, "main.qq"], cwd=folder,
                              env=settings, text=True, capture_output=True, timeout=20)

    generic_main = MAIN.replace("part.Book{", "part.Book<uint>{")
    cases = (
        (MAIN, DIRECT, "Book", 4, 2, PRINT, ["Book.value"]),
        (generic_main, GENERIC, "Book<uint>", 3, 15, PRINT, ["Book.value", "_log"]),
        (generic_main, CLEANUP, "Book<uint>", 6, 2, "implicit cleanup calling 'Receipt.close' requires io", ["Book.value"]),
        (MAIN, DECLARED, "Book", 3, 1, "method effects include 'io'", []),
    )
    for source, module, receiver, line, col, reason, chain in cases:
        expected = f"method '{receiver}.value' performs effect(s) 'io' not declared on 'Meter'"
        out = run(source, module, "--json")
        report = json.loads(out.stdout)
        row, = report["errors"]
        assert out.returncode == 1 and not report["ok"], (tool, out)
        assert (row["code"], row["file"], row["line"], row["col"], row["msg"]) == (
            "E116", "main.qq", 4, 19, expected), (tool, row)
        assert row.get("origin") == {"file": "part.qq", "line": line, "col": col, "reason": reason, "chain": chain}, (tool, row)
        assert "fix" not in row and "suggest" not in row, (tool, row)
        plain = run(source, module)
        via = f" (via {' -> '.join(chain)})" if len(chain) > 1 else ""
        rows = [line.removeprefix(str(folder.resolve()) + os.sep) for line in plain.stderr.splitlines()
                if ": error[" in line or ": note:" in line]
        assert plain.returncode == 1 and rows == [
            f"main.qq:4:19: error[E116]: {expected}",
            f"part.qq:{line}:{col}: note: {reason}{via}",
        ], (tool, plain)

    out = run(MAIN.replace("import part", "import team/part"), DIRECT, "--json", nested=True)
    rows = json.loads(out.stdout)["errors"]
    assert out.returncode == 1 and [r["code"] for r in rows] == ["E113", "E113", "E116"], (tool, rows)
    hidden = rows[-1]
    assert (hidden["file"], hidden["line"], hidden["col"]) == ("team/part.qq", 3, 5), (tool, rows)
    assert "origin" not in hidden, (tool, hidden)
    out = run(MAIN, ALLOWED, "--json")
    assert out.returncode == 0 and json.loads(out.stdout) == {"ok": True}, (tool, out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-iface-effect-") as tmp:
        for tool in (args.qqc, args.qq):
            check(tool.resolve(), Path(tmp))
    print("PASS interface effect origins at the first conversion in both compilers")
