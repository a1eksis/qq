#!/usr/bin/env python3
"""Check that public imports keep the declaring module through every lookup."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

if __package__:
    from .query_session import session
else:
    from query_session import session

ROOT = Path(__file__).resolve().parents[1]
ITEMS = "Row, Slot, count, choose, N, MARK, Read, read, total"
LEAF = """struct Row: n uint
Row.get() uint: n
struct Slot<T>: v T
N=3
MARK="ok"
mut total uint
count() uint: N
choose<T>(x T) T: x
type Read=missing|stale
read() Row!Read: fail stale
_private() uint: 1
pkg internal() uint: 2
"""
PROGRAM = """import surface as api
import left.*
import right: Row, N, MARK
import leaf
struct Batch: items api.Row[api.N]
DEFAULT=api.N+1
value(x uint=api.N) uint: x
through() Row!api.Read: api.read()?
main() uses panic state:
 b=Batch{}
 assert(b.items.len==N && DEFAULT==4 && value()==3)
 take=api.choose<uint>
 a api.Slot<Row>=api.Slot<Row>{leaf.Row{take(count())}}
 r leaf.Row=through() catch { missing: Row{}; stale: a.v }
 assert(r.get()==3)
 n=match "ok" { api.MARK: api.N; _: 0 }
 api.total=n
 assert(leaf.total==3 && total==3 && api.count()==3)
"""


def write(cwd, module, text):
    (cwd / f"{module}.qq").write_text(text, encoding="utf-8")


def run(exe, cwd, *args, status=0):
    p = subprocess.run([exe, *args, "main.qq"], cwd=cwd, timeout=30, text=True,
                       capture_output=True, env=dict(os.environ, QQ_NO_CACHE="1", QQ_STD=str(ROOT / "std")))
    assert p.returncode == status, (exe, args, p.returncode, p.stdout, p.stderr)
    return p.stdout


def field_signatures(compilers, cwd):
    # These names resolve to one declaration. Grouping by resolved type would erase the first spelling.
    imports = "import surface as api\nimport leaf\n"
    record = "struct Batch: a api.Row, _hidden api.Row, b leaf.Row, pkg c api.Slot<leaf.Row>, rows api.Row[api.N], flags byte[api.N+1]"
    write(cwd, "main", imports + record + "\n")
    for public in (False, True):
        flags = ["--pub"] if public else []
        expected = [("a", "api.Row"), ("b", "leaf.Row"), ("rows", "api.Row[api.N]"), ("flags", "byte[api.N + 1]")]
        if not public:
            expected.insert(1, ("_hidden", "api.Row"))
            expected.insert(3, ("c", "api.Slot<leaf.Row>"))
        for layout in (False, True):
            opts = ("--no-deps", *flags, *(["--layout"] if layout else []))
            texts = [run(exe, cwd, "sigs", *opts) for exe in compilers]
            assert texts[0] == texts[1], texts
            for exe in compilers:
                module, = json.loads(run(exe, cwd, "sigs", *opts, "--json"))["modules"]
                batch, = module["structs"]
                assert [(f["name"], f["ty"]) for f in batch["fields"]] == expected, batch
                if layout:
                    assert [f["offset"] for f in batch["fields"]] == ([0, 16, 32, 56] if public else [0, 8, 16, 24, 32, 56])
            if public and not layout:
                assert "struct Batch {a api.Row, b leaf.Row, rows api.Row[api.N], flags byte[api.N + 1]}" in texts[0], texts


def check(compilers, cwd):
    write(cwd, "leaf", LEAF)
    write(cwd, "left", f"pub import leaf: {ITEMS}\n")
    write(cwd, "right", f'pub import "./leaf.qq": {ITEMS}\n')
    write(cwd, "surface", f"pub import left: {ITEMS}\npub import right: {ITEMS}\n")
    write(cwd, "main", PROGRAM)
    for exe in compilers:
        run(exe, cwd, "check", "--safety-cfg-cutover")
        for target in ("interp", "native"):
            run(exe, cwd, "run", "-t", target)

    field_signatures(compilers, cwd)
    write(cwd, "other", "count() uint: 12\n")
    write(cwd, "main", "import surface\nmain(): return\n")
    for text, code in (
        ("pub import left: count\npub import other: count", "E118"),
        ("pub import left: count\ncount() uint: 9", "E118"),
        ("pub import leaf: internal", "E113"),
        ("pub import leaf: _private", "E113"),
        ("pub import left: missing", "E108"),
    ):
        write(cwd, "surface", text + "\n")
        rows = []
        for exe in compilers:
            result = json.loads(run(exe, cwd, "check", "--json", status=1))
            rows.append([(e["code"], e["line"], e["col"], e["msg"]) for e in result["errors"]])
        assert rows[0] == rows[1] and [e[0] for e in rows[0]] == [code], (text, rows)

    write(cwd, "main", "import surface\nmain() uint: surface.count()\n")
    public = "pub import left: count\n"
    write(cwd, "surface", public)
    with session(compilers[1], cwd, "main.qq") as query:
        for exported in (True, False, True):
            write(cwd, "surface", public if exported else public.removeprefix("pub "))
            live = query("c")
            assert live == query("c", fresh=True) and live["ok"] == exported, live
            if not exported:
                assert [e["code"] for e in live["errors"]] == ["E108"], live


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-public-import-") as tmp:
        check((args.qqc.resolve(), args.qq.resolve()), Path(tmp))
    print("Public imports agree across calls, layouts, patterns, visibility and warm revisions")


if __name__ == "__main__":
    main()
