#!/usr/bin/env python3
"""Check value diagnostics at their source and exercise late array widening."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
K = "const K byte[3] = [65,66,67]\n"

# Marks identify the responsible value even when it spans a different line from its label.
INVALID = (
    ("E116", "noop(): _=1\nf(): _=[1,@noop()]\n"),
    ("E116", """struct S: n uint
f() S: S{n=(
 @false)}
"""),
    ("E116", """packed struct Row: tag byte, items uint[2]
struct View: values const []uint
read(p *Row) View: View{values=@p.items}
"""),
    ("E114", K + "f(b bytes): _=[b,@K,@K]\n"),
    ("E114", K + "f(b bytes): _=[@K,b]\n"),
    ("E114", K + "f(b bytes): x bytes[2]=[@K,b]\n"),
    ("E116", """packed struct Row: tag byte, items uint[2]
f(p *Row,a []uint,c const []uint): _=[a,@p.items,c]
"""),
    ("E116", "f(): x uint[2]=[1,@false]\n"),
)
VALID = K + """check(b bytes,s str,c const []byte):
 x=[b,K,s]
 y=[b,K,c]
 assert(x[0]=="xy" && x[1]=="ABC" && x[2]=="end")
 assert(y[0][0]==120 && y[1][2]==67 && y[2][0]==122)
test "late read-only element":
 a byte[2]=[120,121]
 check(a,"end","z")
"""


def check(tool, folder):
    def run(*args, status=1):
        p = subprocess.run([tool, *args, "--json", "main.qq"], cwd=folder, env=dict(os.environ, QQ_NO_CACHE="1"),
                           text=True, capture_output=True, timeout=20)
        assert p.returncode == status, (tool, args, p.stdout, p.stderr)
        return json.loads(p.stdout)

    src = folder / "main.qq"
    for code, marked in INVALID:
        expected = []
        for line, text in enumerate(marked.splitlines(), 1):
            col = 1
            for piece in text.split("@")[:-1]:
                col += len(piece)
                expected.append((code, line, col))
        src.write_text(marked.replace("@", ""), encoding="utf-8")
        rows = run("check")["errors"]
        assert [(e["code"], e["line"], e["col"]) for e in rows] == expected, (tool, marked, rows)
    # A later unresolved name cannot erase an earlier immutable conversion.
    src.write_text(K + "f(b bytes): _=[b,K,missing]\n")
    errors = run("check")["errors"]
    assert sorted((e["code"], e["col"]) for e in errors) == [("E108", 20), ("E114", 18)], errors
    src.write_text(VALID, encoding="utf-8")
    assert run("test", "-t", "interp", status=0)["passed"] == 1


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    p.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    opts = p.parse_args()
    with tempfile.TemporaryDirectory() as td:
        for exe in (opts.qqc, opts.qq):
            check(exe.resolve(), Path(td))
    print("PASS value locations, one diagnostic per element and read-only widening")
