#!/usr/bin/env python3
"""Check statement boundaries and legal separators on both compilers."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FALLIBLE = """go(x uint) uint !a|b:
 if x==1: fail a
 if x==2: fail b
 11
"""

# Mark the offending comma so signature, tuple and arm commas stay in the input.
BAD = (
    "p() (uint,uint): return 1@,2",
    "p() (uint,uint):\n return 1@,2",
    "p() (uint,uint) { return 1@,2 }",
    "p() (uint,uint): 1@,2",
    "p() uint { return 1@, }",
    "p() uint { x=1@, x+1 }",
    "p(v bool) uint:\n v else return 1@,2\n 3",
    "p() uint: match 1 { 1: { return 2@,3 }, _: 4 }",
    FALLIBLE + "p() uint: go(1) catch { a: { return 1@,2 }, b: 4 }",
    "p() uint:\n f=|x uint| { return x@,2 }\n f(1)",
)

# Removing a colon can split a value, change a guard or leave a record in a scalar result.
KEEP_COLON = (
    "f() uint: { ({1}) }",
    "f() uint: { if true: 1 elif false: {2} else: 3 }",
    "f() uint: { match true { _: {1,} } }",
    "f() uint: { if true: match true { _: {1} } else: 2 }",
    "main() int: { if true { 5 } else { 6 }-2 }",
    "g(x int) int: x+1\nmain() int: { match true { _: g }(3) }",
    "f(x ?uint) uint: { match true { _: x else { 7 } } }",
    "f(x uint, uint: uint) uint: { x *uint }",
    "f(req int) int: { req -1 }",
    FALLIBLE + "sum(x,y uint) uint: x+y\nf() uint: { sum(go(1) !a|b:\n  2,\n  3) }",
)

GOOD = FALLIBLE + """struct Pair: x,y uint
struct One: a uint
Wrap.single() uint: {(0)}
struct Wrap<uint>: item uint
wrap(w Wrap<One>) One: w.single()
member(x uint) bool { return x in 1,2 }
pick(x uint) uint: match x { 1: return 3, 2,3: return 4, _: 0 }
early(x uint) uint: go(x) catch { a: return 1, b: return 2 }
plus(a,b uint) uint: a+b
call(x ?uint) uint: return plus(x else return 3,4)
pair(x ?uint) (uint,uint): return (x else return (2,3),4)
array(x ?uint) uint[2]: return [x else return [2,3],4]
record(x ?uint) Pair: return Pair{x else return Pair{2,3},4}
"""


def verify(tool, root):
    path = root / "input.qq"
    config = dict(HOME=str(root), TMPDIR=str(root), QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1")

    def check(source, status, edit=False):
        path.write_text(source)
        result = subprocess.run([tool, "check", "--fix", "--dry-run", "--json", path.name],
                                cwd=root, env=config, capture_output=True, text=True, timeout=20)
        assert result.returncode == status and not result.stderr, (source, result)
        row = json.loads(result.stdout)
        assert row["ok"] == (status == 0) and bool(row.get("edits")) == edit, (source, row)
        return row

    for marked in BAD:
        before, after = marked.split("@")
        row = check(before + after + "\n", 1)
        line = before.count("\n") + 1
        col = len(before.rsplit("\n", 1)[-1]) + 1
        errors = row["errors"]
        assert [(e["code"], e["line"], e["col"]) for e in errors] == [("E010", line, col)], (marked, row)
        assert "return (a, b)" in errors[0]["msg"], row
    for body in ("swap(x,y uint): x,y=y,x", "swap(x,y uint) { x,y=y,x }", "swap(x,y uint):\n x,y=y,x"):
        row = check(body + "\n", 1, edit=True)
        error, = row["errors"]
        assert error["code"] == "E010" and "a,b=(b,a)" in error["msg"], row
        edit, = row["edits"]
        start = body.index("y,x")
        assert edit["p"] == [start, start + 3] and edit["s"] == "(y,x)", row
        check(body.replace("y,x", edit["s"]) + "\n", 0)
    for rhs in ("1,2", "y, x", "y,z", "f(1,2),g()"):
        row = check(f"swap(x,y uint): x,y={rhs}\n", 1)
        assert "a,b=(b,a)" in row["errors"][0]["msg"], row
    for body in (": @", ":\n @", " { @ }"):
        for stmt in ("x,y,z=z,y,x", "x,y=y,x,z", "x,y=v[1,2],q", "x,y=,x", "x,y:=,x"):
            row = check("swap(x,y,z uint)" + body.replace("@", stmt) + "\n", 1)
            error, = row["errors"]
            hint = "expected `]`" if "[" in stmt else "expected a value" if "=," in stmt else "a,b=(b,a)"
            assert error["code"] == "E010" and hint in error["msg"], row
    row = check("swap(x,y uint) { x,y=v[1,2],Pair{3,4}; x,y=y,x }\n", 1, edit=True)
    assert len(row["errors"]) == 2 and [e["s"] for e in row["edits"]] == ["(y,x)"], row
    for source in KEEP_COLON:
        row = check(source + "\n", 1)
        assert all(e["code"] != "E017" for e in row["errors"]), (source, row)
    check(GOOD, 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-comma-") as d:
        for tool in (args.qq, args.qqc):
            verify(tool.resolve(), Path(d).resolve())
    print("PASS statement commas and nested list separators")


if __name__ == "__main__":
    main()
