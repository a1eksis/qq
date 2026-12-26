#!/usr/bin/env python3
"""Check parser recovery, value locations and late array widening."""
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
AMBIGUOUS_CLOSE = (
    """struct Leaf: n uint
Leaf.close(): n=0
struct Hook: item Leaf
Hook.reset(c bool):
 if c: self.item.close()
main() { h=Hook{Leaf{1}}; h.reset(true); h.item.close() }
""",
    """struct Leaf: n uint
Leaf.close(): n=0
struct Hook: item Leaf
Hook.reset(c bool):
 while c { self.item.close(); return }
main() { h=Hook{Leaf{1}}; h.reset(true); h.item.close() }
""",
)


def import_repairs(src, run):
    body = "\nmain(): _=1\n"
    slash = "use '/' in module paths, as in 'import std/str'"
    group = "write one import per module, as in 'import a/b'"
    public = "write 'pub import a/b: c' to re-export a symbol"
    cases = (
        ("import std@::str", "E010", slash, "import std/str"),
        ("import std@::str as text", "E010", slash, "import std/str as text"),
        ("import std@::str::Buf", "E010", "write 'import std/str: Buf' to select a module symbol", "import std/str: Buf"),
        ("import std@::str::{\n Buf,\n buf_new,\n}", "E010", "write 'import std/str: a, b' to select symbols", "import std/str: Buf, buf_new"),
        ("import std@::{\n str,\n vec,\n}", "E010", "write 'import a/b' for a module or 'import a: b' for a symbol", "import std/str\nimport std/vec"),
        ("import std/@{str,vec}", "E010", group, "import std/str\nimport std/vec"),
        ("import std/wrong/@{\n str,\n vec,\n}", "E010", group, None),
        ("import std/str: @{\n Buf,\n}", "E010", "write 'import a: b, c' to select symbols", "import std/str: Buf"),
        ("pub import std@::str", "E010", public, "pub import std/str: Buf"),
        ("pub import std@::str::Buf", "E010", "write 'pub import std/str: Buf' to select a module symbol", "pub import std/str: Buf"),
        ("pub import std/str: @{Buf}", "E010", public, "pub import std/str: Buf"),
        ("@import std", "E108", "unknown module 'std' (list modules with 'qq std')", None),
        ("@import stdo/str", "E108", "unknown module 'stdo/str'", None),
    )
    for marked, code, message, repaired in cases:
        at = marked.index("@")
        broken = marked.replace("@", "")
        src.write_text(broken + body)
        rows = run("check")["errors"]
        assert [(e["code"], e["line"], e["col"], e["msg"]) for e in rows] == [
            (code, 1, at + 1, message)
        ], (marked, rows)
        if message == slash:
            assert rows[0]["fix"] == {"line": 1, "p": [at, at + 2], "old": "::", "new": "/"}, rows
            assert broken[:at] + rows[0]["fix"]["new"] + broken[at + 2:] == repaired
        else:
            assert "fix" not in rows[0], rows
        if repaired is not None:
            src.write_text(repaired + body)
            assert run("check", status=0)["ok"]

    src.write_text("import std/{\nstr,\nvec,\n}; bad(+): _=1\n")
    rows = run("check")["errors"]
    assert [(e["code"], e["line"], e["col"]) for e in rows] == [("E010", 1, 12), ("E014", 4, 8)], rows

    # A real path still goes to the resolver, even when the project also uses the SDK.
    src.write_text('import "../escape"' + body)
    rows = run("check")["errors"]
    assert len(rows) == 1 and rows[0]["code"] == "E001" and "unsafe import path '../escape'" in rows[0]["msg"], rows
    (src.parent / "std.qq").write_text("n() uint: 1\n")
    src.write_text("import std\nmain(): assert(std.n()==1)\n")
    assert run("check", status=0)["ok"]
    (src.parent / "std.qq").unlink()


def check(tool, folder):
    def run(*args, status=1):
        p = subprocess.run([tool, *args, "--json", "main.qq"], cwd=folder, env=dict(os.environ, QQ_NO_CACHE="1"),
                           text=True, capture_output=True, timeout=20)
        assert p.returncode == status, (tool, args, p.stdout, p.stderr)
        return json.loads(p.stdout)

    src = folder / "main.qq"
    import_repairs(src, run)
    # A bad method and a misplaced block each produce one error. The next declaration still parses.
    src.write_text("""import str/
import str: a,42
type = bad
iface I { fn !42(x,y uint), ok() }
if true:
 return 8
bad(+): _=1
f(x const uint): _=x
p(xs []uint): for i,x xs { _=x }
g():
 x=0..1
h() { _=3
""")
    rows = run("check")["errors"]
    assert [(e["line"], e["col"], e["code"], e["msg"]) for e in rows] == [
        (1, 12, "E011", "expected module path segment, found newline"),
        (2, 15, "E011", "expected imported symbol, found integer"),
        (3, 6, "E011", "expected error alias name, found '='"),
        (4, 15, "E019", "expected interface method name, found integer"),
        (5, 1, "E012", "unexpected 'if' at top level (put statements inside a function)"),
        (7, 5, "E014", "unexpected '+' in parameter list"),
        (8, 11, "E010", "expected `*` or `[]` after `const`, found 'uint'"),
        (9, 23, "E010", "expected `in`, found 'xs'"),
        (11, 5, "E010", "unexpected '..' in statement"),
        (13, 1, "E010", "expected `}`, found end of file"),
    ], (tool, rows)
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
    for marked in AMBIGUOUS_CLOSE:
        src.write_text(marked, encoding="utf-8")
        rows = run("check")["errors"]
        assert [(e["code"], e["line"], e["col"]) for e in rows] == [
            ("E123", 6, 27), ("E123", 6, 42)
        ], (tool, marked, rows)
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
    print("PASS import repairs, parser recovery, value locations and read-only widening")
