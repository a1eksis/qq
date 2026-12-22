#!/usr/bin/env python3
"""Check versioned semantic rename plans and rejection without changing files."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import tempfile

if __package__:
    from .lsp_session import Client, units
    from .query_session import ROOT, stdio_process
else:
    from lsp_session import Client, units
    from query_session import ROOT, stdio_process


CAPABILITIES = {"workspace": {"workspaceEdit": {"documentChanges": True}}}
VIRTUAL = "untitled:rename.qq"


def position(text, needle, occurrence=0):
    offset = -1
    for _ in range(occurrence + 1):
        offset = text.index(needle, offset + 1)
    before = text[:offset]
    return {"line": before.count("\n"), "character": units(before.rsplit("\n", 1)[-1])}


def request(c, method, params):
    c.request += 1
    c.send(method, params, c.request)
    reply = c.receive()
    assert reply.get("id") == c.request, reply
    return reply


def rename(c, text, needle, new_name, uri=VIRTUAL, occurrence=0):
    return request(c, "textDocument/rename", {
        "textDocument": {"uri": uri}, "position": position(text, needle, occurrence), "newName": new_name,
    })


def offset(text, pos):
    lines = text.splitlines(keepends=True)
    prefix = "".join(lines[:pos["line"]])
    line = lines[pos["line"]] if pos["line"] < len(lines) else ""
    encoded = line.encode("utf-16-le")
    return len(prefix) + len(encoded[:pos["character"] * 2].decode("utf-16-le"))


def apply_plan(reply, sources, versions):
    assert "result" in reply, reply
    plan = reply["result"]
    assert set(plan) == {"documentChanges"}, plan
    result = dict(sources)
    seen = set()
    for change in plan["documentChanges"]:
        document = change["textDocument"]
        uri = document["uri"]
        assert uri in sources and uri not in seen, change
        seen.add(uri)
        assert document["version"] == versions[uri], document
        text = sources[uri]
        edits = [(offset(text, edit["range"]["start"]), offset(text, edit["range"]["end"]), edit["newText"])
                 for edit in change["edits"]]
        assert edits == sorted(edits, reverse=True), edits
        last = len(text)
        for start, end, replacement in edits:
            assert 0 <= start < end <= last, edits
            result[uri] = result[uri][:start] + replacement + result[uri][end:]
            last = start
    assert seen, plan
    return result


@contextmanager
def client(qq, cache, capabilities=CAPABILITIES, expected_stderr=b""):
    options = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_CACHE=str(cache))
    with stdio_process([str(qq), "lsp"], env=options, expected_stderr=expected_stderr) as proc:
        c = Client(proc)
        init = c.call("initialize", {"capabilities": capabilities})
        assert bool(init["capabilities"].get("renameProvider")) == bool(capabilities), init
        c.send("initialized", {})
        yield c
        assert c.call("shutdown", None) is None
        c.send("exit", None)


def check_local(c):
    cases = (
        ('f(x uint) uint { _="🦘é"; x+1 }\nmain(): assert(f(2)==3)\n', "x+1", "count", "x", "count"),
        ("struct Box: value uint\nf(b Box) uint: b.value\n", "value uint", "item", "value", "item"),
        ("enum Kind: one,two\nf() Kind: Kind.one\n", "one,two", "first", "one", "first"),
        ("const LIMIT=3\nf() uint: LIMIT+1\n", "LIMIT=", "MAX", "LIMIT", "MAX"),
        ("id<T>(x T) T: x\nf() uint: id(3)\n", "T>", "Item", "T", "Item"),
        ("struct Box: value uint\nBox.get() uint: value\nf(b Box) uint: b.get()\n", "get() uint", "read", "get", "read"),
        ("f(x uint) uint: x+1\ng() uint: f(x=2)\n", "x uint", "count", "x", "count"),
        ("f(x uint) uint:\n y=3\n cb=|z uint| x+y+z\n cb(2)\n", "y=3", "amount", "y", "amount"),
        ("f(long_name uint) uint: long_name\n", "ong_name uint", "x", "long_name", "x"),
        ('extern "strlen" length(p const *byte) uint uses mem\nf(p const *byte) uint uses mem: length(p)\n',
         "length(p const", "measure", "length", "measure"),
        ("f(x uint) uint req x>0 ens ret>x: x+1\nmain():_=f(1)\n", "x uint", "count", "x", "count"),
    )
    for version, (source, needle, new_name, old, new) in enumerate(cases, 1):
        assert not c.edit("Open", source, v=version, uri=VIRTUAL)
        at = position(source, needle)
        prepared = c.call("textDocument/prepareRename", {"textDocument": {"uri": VIRTUAL}, "position": at})
        assert prepared["placeholder"] == old, prepared
        assert source[offset(source, prepared["range"]["start"]):offset(source, prepared["range"]["end"])] == old
        reply = rename(c, source, needle, new_name)
        changed = apply_plan(reply, {VIRTUAL: source}, {VIRTUAL: version})[VIRTUAL]
        expected = source.replace(old, new)
        assert changed == expected, (source, reply, changed, expected)
        assert not c.edit("Change", changed, v=version + 100, uri=VIRTUAL)
        after = position(changed, new)
        assert c.call("textDocument/prepareRename", {"textDocument": {"uri": VIRTUAL}, "position": after})["placeholder"] == new
        c.edit("Close", uri=VIRTUAL)


def check_rejections(c):
    cases = (
        ("f(x,y uint) uint: x+y\n", "x+y", "y"),
        ("const y=8\nf(x uint) uint: x+y\n", "x+y", "y"),
        ("f(x uint) uint:\n if true:\n  y=1\n  _=x+y\n x\n", "x+y", "y"),
        ("struct A: x uint\nstruct B: x uint\nget<T>(v T) uint: v.x\nmain(): _=get(A{1})+get(B{2})\n", "x uint", "item"),
        ("struct R: old,fresh uint\nf() uint:\n old=7\n r=R{=old}\n r.old\n", "old=7", "fresh"),
        ("struct R: old,fresh uint\nf() uint:\n old=7\n r=R{=old}\n r.old\n", "old,fresh", "other"),
        ("struct R: n uint\nR.close(): _=n\nf(): _=R{7}\n", "close()", "dispose"),
        ("struct R: n uint\nR.dispose(): _=n\nf(): _=R{7}\n", "dispose()", "close"),
        ("main(): _=1\n", "main()", "start"),
        ("f(): _=1\n", "f()", "main"),
        ("extern strlen(p const *byte) uint uses mem\nf(p const *byte) uint uses mem: strlen(p)\n",
         "strlen(p const", "length"),
        ("identity<T>(x T) T: x\n", "x T", "y"),
        ("struct A: value uint\nget<T>(v T) uint: v.value\n", "value uint", "item"),
        ("enum E: old,new\nf<T>(x E) uint:\n match x { E.old:1,E.new:2 }\nmain():_=0\n",
         "old,new", "fresh"),
        ("const OLD=1\nf<T>(v uint) uint:\n match v { OLD:1,_:2 }\nmain():_=0\n", "OLD=", "FRESH"),
        ("struct It: n uint\nIt.next() ?uint:\n if n==0:return none\n n--\n n\n"
         "walk<T>(xs T):\n for item in xs: _=item\nmain():_=0\n", "next()", "advance"),
    )
    for source, needle, new_name in cases:
        assert not c.edit("Open", source, v=1, uri=VIRTUAL)
        answer = rename(c, source, needle, new_name)
        assert answer.get("error", {}).get("code") == -32803, answer
        assert c.call("textDocument/prepareRename", {"textDocument": {"uri": VIRTUAL},
                                                    "position": position(source, needle)}) is not None
        c.edit("Close", uri=VIRTUAL)
    # Imported virtual roots support parsing but have no import-resolution base.
    source = "import missing\nf() uint: 1\ng() uint: f()\n"
    assert not c.edit("Open", source, v=1, uri=VIRTUAL)
    answer = rename(c, source, "f() uint", "fresh")
    assert answer.get("error", {}).get("code") == -32803, answer
    assert c.call("textDocument/prepareRename", {"textDocument": {"uri": VIRTUAL},
                                                "position": position(source, "f() uint")}) is None
    assert c.fmt(uri=VIRTUAL)
    c.edit("Close", uri=VIRTUAL)
    source = 'f(x uint) uint { _="🦘"; x }\n'
    assert not c.edit("Open", source, v=1, uri=VIRTUAL)
    for name in ("", "_", "if", "two words", "1x", "x-y", "🦘"):
        answer = rename(c, source, "x }", name)
        assert answer.get("error", {}).get("code") == -32803, answer
    inside_surrogate = position(source, "🦘")
    inside_surrogate["character"] += 1
    answer = request(c, "textDocument/rename", {"textDocument": {"uri": VIRTUAL},
                                             "position": inside_surrogate, "newName": "name"})
    assert answer.get("error", {}).get("code") == -32602, answer
    c.edit("Close", uri=VIRTUAL)


def check_imports(c, cwd):
    helper = cwd / "helper.qq"
    entry = cwd / "main.qq"
    original_helper = "leaf(n uint) uint: n+1\n"
    original_entry = "import helper as h\nmain(): assert(h.leaf(n=2)==3)\n"
    helper.write_text(original_helper)
    entry.write_text(original_entry)
    source = original_entry.replace("2", "4").replace("3", "5")
    assert not c.edit("Open", source, v=7, uri=entry.as_uri())
    reply = rename(c, source, "leaf", "next", uri=entry.as_uri())
    changed = apply_plan(reply, {entry.as_uri(): source, helper.as_uri(): original_helper},
                         {entry.as_uri(): 7, helper.as_uri(): None})
    assert changed == {entry.as_uri(): source.replace("leaf", "next"),
                       helper.as_uri(): original_helper.replace("leaf", "next")}, changed
    assert helper.read_text() == original_helper and entry.read_text() == original_entry
    # Opening a second snapshot gives every edited file a document version.
    assert not c.edit("Open", original_helper, v=-4, uri=helper.as_uri())
    reply = rename(c, original_helper, "leaf", "next", uri=helper.as_uri())
    apply_plan(reply, {entry.as_uri(): source, helper.as_uri(): original_helper},
               {entry.as_uri(): 7, helper.as_uri(): -4})
    c.edit("Close", uri=helper.as_uri())
    c.edit("Close", uri=entry.as_uri())
    source = 'import std/str\nmain() uses alloc: _=str.repeat("x",2)\n'
    assert not c.edit("Open", source, v=1, uri=entry.as_uri())
    prepared = c.call("textDocument/prepareRename", {"textDocument": {"uri": entry.as_uri()},
                                                     "position": position(source, "repeat")})
    assert prepared is None, prepared
    answer = rename(c, source, "repeat", "other", uri=entry.as_uri())
    assert answer.get("error", {}).get("code") == -32803, answer
    c.edit("Close", uri=entry.as_uri())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--resources", action="store_true", help="also count outstanding CLI allocations")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        cwd = Path(tmp)
        qq = args.qq.resolve()
        expected_stderr = b""
        if args.resources:
            if __package__:
                from .cli_resources import build
            else:
                from cli_resources import build
            qq = build(qq, cwd, dict(os.environ, QQ_STD=str(ROOT / "std")))
            expected_stderr = b"\nlive=0\n"
        with client(qq, cwd / "cache", expected_stderr=expected_stderr) as c:
            check_local(c)
            check_rejections(c)
            check_imports(c, cwd)
        with client(qq, cwd / "cache", {}, expected_stderr) as c:
            source = "f(x uint) uint: x\n"
            assert not c.edit("Open", source, v=1, uri=VIRTUAL)
            answer = rename(c, source, "x uint", "name")
            assert answer.get("error", {}).get("code") == -32601, answer
        if __package__:
            from .lsp_rename_workspace import run_checks
        else:
            from lsp_rename_workspace import run_checks
        run_checks(qq, cwd / "workspaces", expected_stderr)
    print("LSP semantic rename checks passed")


if __name__ == "__main__":
    main()
