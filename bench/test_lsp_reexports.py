#!/usr/bin/env python3
"""Check editor lookups through selective public imports."""
import argparse
from pathlib import Path
import tempfile

if __package__:
    from .lsp_harness import RENAME_CAPABILITIES, _apply_rename_plan, _rename, span, units
    from .test_lsp_incremental import ROOT, server
else:
    from lsp_harness import RENAME_CAPABILITIES, _apply_rename_plan, _rename, span, units
    from test_lsp_incremental import ROOT, server


SYMBOLS = "Row, Slot, N, MARK, Read, count, choose, len, size"
LEAF = """struct Row: n uint
struct Slot<T>: v T
N=3
MARK="ok"
type Read=missing|stale
/// Count one input.
count(input uint) uint: input+1
choose<T>(input T) T: input
unlisted() uint: 0
pkg package_only() uint: 0
len=4
size=4
"""
MAIN = """import facade as api
struct Batch: items api.Row[api.N]; next uint[api.N+1]
DEFAULT=api.N+1
through(a api.Slot<api.Row>) api.Row!api.Read: fail missing
pick(s str) uint: match s { api.MARK: 1; _: 0 }
main() uint:
 _="é🙂"; selected=api.choose<uint>
 api.count(input=selected(DEFAULT))
"""


def col(line, word):
    return units(line[:line.index(word)])


def navigation(client, texts, files, uri):
    leaf = (files["leaf"], LEAF.splitlines())
    lines = MAIN.splitlines()
    for row, spelling, word, decl, start in (
        (1, "api.Row", "Row", 0, 7),
        (1, "api.N", "N", 2, 0),
        (2, "api.N", "N", 2, 0),
        (3, "api.Slot", "Slot", 1, 7),
        (3, "api.Read", "Read", 4, 5),
        (4, "api.MARK", "MARK", 3, 0),
        (6, "api.choose", "choose", 7, 0),
        (7, "api.count", "count", 6, 0),
    ):
        at = col(lines[row], spelling) + len("api.")
        assert leaf[1][decl][start:start + len(word)] == word
        expected = {"uri": leaf[0], "range": span(decl, start, start + len(word))}
        hit = client.definition(row, at, uri)
        assert hit == expected, (spelling, hit, expected)
    at = col(lines[1], "api.N+1") + len("api.")
    assert client.definition(1, at, uri) == {"uri": leaf[0], "range": span(2, 0, 1)}
    at = col(lines[7], "api.count") + len("api.")
    hover = client.hover(7, at, uri)
    assert hover and "Count one input." in hover, hover
    sig = client.at("signatureHelp", 7, col(lines[7], "input"), uri)
    assert sig["signatures"][0]["label"] == "count(input uint) uint", sig
    refs = client.call("textDocument/references", {
        "textDocument": {"uri": uri}, "position": {"line": 7, "character": at},
        "context": {"includeDeclaration": True},
    })
    assert {r["uri"] for r in refs} == {files[x] for x in ("leaf", "left", "right", "facade", "main")}, refs
    assert len(refs) == 6, refs
    sources = {files[name]: text for name, text in texts.items() if name != "other"}
    versions = {path: 1 if path == uri else None for path in sources}
    for token, old, new in (("count(", "count", "measure"), ("N]", "N", "LENGTH")):
        edits = _rename(client, MAIN, token, new, uri)
        changed = _apply_rename_plan(edits, sources, versions)
        assert changed == {path: text.replace(old, new) for path, text in sources.items()}, changed


def completions(client, uri):
    cases = (
        ("import facade as api", "api.co", {"count"}, set()),
        ("import facade as api", "api.", {"count", "Row", "Read", "direct"}, {"unlisted", "package_only"}),
        ("import facade.*", "co", {"count"}, set()),
        ("import facade: count", "co", {"count"}, set()),
        ("import facade: Row", "co", set(), {"count"}),
        ("import left.*\nimport right.*", "co", {"count"}, set()),
        ("import facade.*\nimport other.*", "co", set(), {"count"}),
        ("import facade as api\nstruct Local: cost uint", "api.co", {"cost"}, {"count"}),
    )
    for v, (imports, expr, yes, no) in enumerate(cases, 2):
        block = "main() uint:\n api=Local{cost=7}\n " if "struct Local" in imports else "main() uint: "
        text = imports + "\n" + block + expr + "\n"
        client.edit("Change", text, v, uri)
        line = text.splitlines()[-1]
        items = client.at("completion", text.count("\n") - 1, units(line), uri)
        labels = {item["label"] for item in items}
        assert yes <= labels and not (no & labels), (imports, expr, yes, no, items)
        if "count" in yes:
            count, = [i for i in items if i["label"] == "count"]
            assert count["detail"] == "count(input uint) uint"
            assert count["documentation"] == "Count one input."


def partial(client, uri, leaf):
    text = "import facade: count\nmain() uint: facade.\n"
    assert client.edit("Change", text, 20, uri)
    expected = {"uri": leaf, "range": span(6, 0, 5)}
    before = client.definition(0, 15, uri)
    labels = client.labels(1, units(text.splitlines()[1]), uri)
    after = client.definition(0, 15, uri)
    assert before == expected == after, (before, expected, after)
    assert "count" in labels, labels


def reflected_properties(client, root, leaf):
    text = """import facade as api
import facade as Shape
api="ab"
struct Shape: x uint
DEFAULT=api.len+1
REFLECTED=Shape.size+1
struct Record: values uint[api.len+1], shape_bytes uint[Shape.size+1]
main() uint: DEFAULT+REFLECTED
"""
    uri = (root / "properties.qq").as_uri()
    assert not client.edit("Open", text, 1, uri)
    lines = text.splitlines()
    for row, spelling in ((4, "api.len"), (5, "Shape.size"), (6, "api.len"), (6, "Shape.size")):
        at = col(lines[row], spelling) + spelling.index(".") + 1
        found = client.definition(row, at, uri)
        assert found is None or found["uri"] != leaf, (spelling, found)


def check(qq, root):
    texts = {
        "leaf": LEAF,
        "left": f"pub import leaf: {SYMBOLS}\n",
        "right": f'pub import "./leaf.qq": {SYMBOLS}\n',
        "facade": f"pub import left: {SYMBOLS}\npub import right: {SYMBOLS}\ndirect() uint: 7\n",
        "other": "count(input uint) uint: input\n",
        "main": MAIN,
    }
    files = {}
    for name, text in texts.items():
        p = root / (name + ".qq")
        p.write_text(text)
        files[name] = p.as_uri()
    with server(qq, root, rootUri=root.as_uri(), capabilities=RENAME_CAPABILITIES) as client:
        assert not client.edit("Open", MAIN, 1, files["main"])
        navigation(client, texts, files, files["main"])
        completions(client, files["main"])
        partial(client, files["main"], files["leaf"])
        reflected_properties(client, root, files["leaf"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-lsp-exports-") as tmp:
        check(args.qq.resolve(), Path(tmp))
    print("Editor lookups agree with checked public imports")


if __name__ == "__main__":
    main()
