#!/usr/bin/env python3
"""Exercise qq lsp over framed stdio. Add --bench for median request latency."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import statistics
import subprocess
import tempfile
import time

if __package__:
    from .query_session import ROOT, stdio_process
else:
    from query_session import ROOT, stdio_process

URI = "file:///tmp/qq%20editor.qq"


def units(s):
    return len(s.encode("utf-16-le")) // 2


def span(line, start, end):
    return {"start": {"line": line, "character": start}, "end": {"line": line, "character": end}}


class Client:
    def __init__(self, proc):
        self.proc = proc
        self.pending = bytearray()
        self.request = 0
        self.published = {}

    def write(self, body):
        self.proc.stdin.write(f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
        self.proc.stdin.flush()

    def send(self, method, params, req=None, escaped=False):
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        if req is not None:
            msg["id"] = req
        self.write(json.dumps(msg, ensure_ascii=escaped, separators=(",", ":")).encode())

    def _message(self):
        def read():
            out = self.proc.stdout
            assert select.select([out], [], [], 10)[0], "LSP timeout"
            data = os.read(out.fileno(), 65536)
            assert data, self.proc.poll()
            self.pending.extend(data)

        while b"\r\n\r\n" not in self.pending:
            read()
        head, _, rest = self.pending.partition(b"\r\n\r\n")
        assert head.startswith(b"Content-Length: "), head
        n = int(head.split(b":", 1)[1])
        self.pending = rest
        while len(self.pending) < n:
            read()
        result = json.loads(self.pending[:n])
        del self.pending[:n]
        assert result["jsonrpc"] == "2.0"
        return result

    def receive(self, uri=None, version=None):
        # An edit can republish diagnostics for other open documents too.
        while True:
            msg = self._message()
            if msg.get("method") != "textDocument/publishDiagnostics":
                return msg
            data = msg["params"]
            self.published[data["uri"]] = data
            if data["uri"] == uri and data.get("version") == version:
                return msg

    def call(self, method, params):
        reply = self.request_raw(method, params)
        return reply["result"]

    def request_raw(self, method, params):
        self.request += 1
        self.send(method, params, self.request)
        reply = self.receive()
        assert reply.get("id") == self.request, reply
        return reply

    def edit(self, kind, text="", v=None, uri=URI, escaped=False):
        doc = {"uri": uri}
        if v is not None and kind in ("Open", "Change"):
            doc["version"] = v
        args = {"textDocument": doc}
        if kind == "Open":
            doc.update(languageId="qq", text=text)
        elif kind == "Change":
            args["contentChanges"] = [{"text": text}]
        elif kind == "Save" and text:
            args["text"] = text
        self.send("textDocument/did" + kind, args, escaped=escaped)
        msg = self.receive(uri, v)
        assert msg["method"] == "textDocument/publishDiagnostics"
        data = msg["params"]
        assert data["uri"] == uri and data.get("version") == v, data
        return data["diagnostics"]

    def at(self, method, line, ch, uri=URI):
        args = {"textDocument": {"uri": uri}, "position": {"line": line, "character": ch}}
        return self.call("textDocument/" + method, args)

    def hover(self, line, ch, uri=URI):
        hit = self.at("hover", line, ch, uri)
        return hit["contents"]["value"] if hit else None

    def definition(self, line, ch, uri=URI):
        hit = self.at("definition", line, ch, uri)
        if isinstance(hit, list) and hit:
            hit, = hit
        return hit

    def labels(self, line, ch, uri=URI):
        result = self.at("completion", line, ch, uri)
        items = result["items"] if isinstance(result, dict) else result
        return {item["label"] for item in items}

    def check_errors(self, uri, version, *codes):
        data = self.published[uri]
        assert data["version"] == version and tuple(d["code"] for d in data["diagnostics"]) == codes, data

    def fmt(self, uri=URI):
        return self.call("textDocument/formatting", {"textDocument": {"uri": uri},
                                                     "options": {"tabSize": 2, "insertSpaces": True}})


def check(c):
    line = ' _="é中🙂e\u0301"; _=foo(); _=missing_name'
    src = "/// Returns one.\nfoo() uint: 1\nmain():\n" + line
    bad = units(line.split("missing_name")[0])
    col = units(line.split("foo")[0])
    errors = c.edit("Open", src, 1)
    assert len(errors) == 1 and errors[0]["code"] == "E108", errors
    assert errors[0]["range"] == span(3, bad, bad + len("missing_name")), errors
    assert c.edit("Change", src, 2, escaped=True) == c.edit("Save", v=2) == errors
    assert c.definition(3, bad) in (None, [])
    assert c.definition(3, col + 1) == {"uri": URI, "range": span(1, 0, 3)}
    assert "foo" in c.labels(3, col + 2)
    for i in range(3):
        tip = c.hover(3, col + i)
        assert "foo() uint" in tip and "Returns one." in tip
    for ch in (-1, 0.5, units(line.split("🙂")[0]) + 1, units(line), 999999):
        assert c.hover(3, ch) is None, ch
    assert c.fmt()[0]["range"]["end"] == {"line": 3, "character": units(line)}

    # Invalid or stale notifications must not replace the current revision.
    def change(v, text):
        return {"textDocument": {"uri": URI, "version": v}, "contentChanges": [{"text": text}]}

    for v in (1, 2, "5", 3.5, 2**31):
        c.send("textDocument/didChange", change(v, "main(): _=0"))
    c.send("textDocument/didChange", change(3, "\ud800"), escaped=True)
    raw = {"jsonrpc": "2.0", "method": "textDocument/didChange", "params": change(3, "INVALID")}
    c.write(json.dumps(raw).encode().replace(b"INVALID", b"\xff"))
    partial = change(3, "x")
    partial["contentChanges"][0]["range"] = span(99, 0, 3)
    c.send("textDocument/didChange", partial)
    assert "foo() uint" in c.hover(3, col)
    assert c.edit("Save", v=2) == errors

    for v, (text, code, end) in enumerate((("main(): _=🙂", "E006", 12), ("main(): _=", "E016", 10)), 3):
        diag = c.edit("Change", text, v, escaped=True)[0]
        assert diag["code"] == code and diag["range"] == span(0, 10, end), diag
        assert not c.fmt()
    clean = 'foo() uint: 1\nmain():\n _="foo"\n _=foo() // foo\n'
    assert not c.edit("Change", clean, 5)
    assert c.hover(2, 4) is None and c.hover(3, 12) is None
    assert "foo() uint" in c.hover(3, 4)
    expr = 'import std/str\nfoo() uint: 1\nmain() uses alloc:\n use t=f"foo {foo()}"'
    multi = change(6, "main(): _=wrong")
    multi["contentChanges"].append({"extra": [1, {}], "text": expr})
    req = {"jsonrpc": "2.0", "method": "textDocument/didChange", "params": multi}
    c.write(json.dumps(req, indent=2).replace('"text":', '"\\u0074ext":').encode())
    assert c.receive(URI, 6)["params"] == {"uri": URI, "version": 6, "diagnostics": []}
    assert c.hover(3, 9) is None and "foo() uint" in c.hover(3, 14)
    assert not c.edit("Save", clean, 6)
    assert "foo() uint" in c.hover(3, 4)
    implicit = expr.removeprefix("import std/str\n") + '\n assert("1"==f"{foo():x}")'
    assert not c.edit("Change", implicit, 7)
    assert c.fmt() and "foo() uint" in c.hover(2, 14)
    broken = implicit.replace("{foo()}", "{}")
    assert c.edit("Change", broken, 8)[0]["code"] == "E018"
    assert not c.fmt()
    mixed = 'foo() uint: "bad"\nmain() uses alloc:\n use t=f"{true:x} {missing}"'
    errors = c.edit("Change", mixed, 9)
    assert [(d["code"], d["range"]["start"]["line"]) for d in errors] == [
        ("E116", 0), ("E116", 2), ("E108", 2)
    ], errors
    assert not c.edit("Change", clean, 10)
    # A contextual marker must not inherit a function or method's hover.
    names = "struct S: n uint\r\nS.with(x uint) uint: n+x\r\nuse(x uint) uint: x\r\n"
    body = 'f(use s S) uint { _="🙂é"; with s; use v=use(1); s.with(v) }'
    assert not c.edit("Change", names + body, 11)

    def tip_at(fragment):
        return c.hover(3, units(body[:body.index(fragment)]))

    assert tip_at("use s") is None and tip_at("with s") is None and tip_at("use v") is None
    assert "use(x uint)" in tip_at("use(1)") and "S.with(x uint)" in tip_at("with(v)")
    shadow = "pick(x uint) uint:\n if x==0:\n  x uint=7\n  return x\n x\nmain(): _=pick(0)\n"
    assert not c.edit("Change", shadow, 12)
    assert c.definition(3, 9) == {"uri": URI, "range": span(2, 2, 3)}
    assert c.definition(4, 1) == {"uri": URI, "range": span(0, 5, 6)}
    other = "file:///tmp/other/qq%20editor.qq"
    assert not c.edit("Open", clean.replace("foo", "bar"), -2, other)
    assert not c.edit("Close")
    assert c.hover(0, 1) is None and not c.fmt()
    assert "bar() uint" in c.hover(0, 1, other)
    assert not c.edit("Open", "iface Writer: feed(x uint) uint\nmain(): _=1\n", 0)
    assert "iface Writer" in c.hover(0, 6)
    assert "bar() uint" in c.hover(0, 1, other)
    assert not c.edit("Close", uri=other)
    assert not c.edit("Close")

    loop = "main(): for i..=4 if even(i): _=i"
    for eol in ("\n", "\r\n", "\r"):
        text = eol.join(["even(i uint) bool: i%2==0", loop, ""])
        assert not c.edit("Open", text)
        assert "even(i uint) bool" in c.hover(1, loop.index("even"))
        edit, = c.fmt()
        assert edit["range"]["end"] == {"line": 2, "character": 0}
        assert "if even(i)" in edit["newText"]
        assert not c.edit("Close")
    assert not c.edit("Open", "")
    assert c.fmt()[0]["range"] == span(0, 0, 0)
    assert not c.edit("Close")


def check_bindings(c):
    src = ("pick(x uint) uint:\n if x==0:\n  x uint=x+1\n  x=x+1\n  cb=move || { x }; return cb()\n"
           " x,y=(x+1,x)\n inc=|x uint| x+1\n inc(y)+x\n"
           "value() uint: 1\ninspect() uint:\n value uint=value()\n value\n"
           "broken(): _=missing_name\n")
    diag, = c.edit("Open", src, 1)
    assert diag["code"] == "E108" and diag["range"]["start"]["line"] == 12, diag
    for line, col, target in (
        (2, 9, span(0, 5, 6)), (2, 2, span(2, 2, 3)), (4, 15, span(2, 2, 3)),
        (6, 14, span(6, 6, 7)), (7, 5, span(5, 3, 4)), (7, 8, span(0, 5, 6)),
        (10, 12, span(8, 0, 5)), (11, 1, span(10, 1, 6)),
    ):
        hit = c.definition(line, col)
        assert hit == {"uri": URI, "range": target}, (line, col, hit)
    assert c.at("documentHighlight", 4, 15) == [
        {"range": span(row, col, col + 1)} for row, col in ((2, 2), (3, 2), (3, 4), (4, 15))
    ]
    assert c.at("signatureHelp", 4, 30)["signatures"][0]["label"] == "cb() uint"
    assert "value() uint" not in (c.hover(11, 2) or "")

    src = ("struct Point: x int\nkind() str: (Point,str).kind\n"
           "pair() bool: (*(*Point,Point)).is_pointer\nsize(Point int) uint: (Point,0).size\n")
    assert not c.edit("Change", src, 2)
    assert c.definition(1, 13) == {"uri": URI, "range": span(0, 7, 12)}
    assert "struct Point: x int" in c.hover(2, 23)
    assert c.definition(3, 23) == {"uri": URI, "range": span(3, 5, 10)}
    refs = c.call("textDocument/references", {
        "textDocument": {"uri": URI}, "position": {"line": 1, "character": 13},
        "context": {"includeDeclaration": False},
    })
    assert refs == [{"uri": URI, "range": span(row, col, col + 5)} for row, col in ((1, 13), (2, 17), (2, 23))], refs
    assert not c.edit("Close")


def check_signatures(c):
    line = ' puts(f"🦦 {add(calculate(c=2,a=3),4)}")'
    src = ("/// Add two numbers.\nadd(a,b uint) uint: a+b\n"
           "calculate(a uint,b uint=3,c uint=4) uint req b>0 ens ret==add(a/b,c): a/b+c\n"
           "main() uses io alloc:\n")
    assert not c.edit("Open", src + line + "\n", 1)

    def signature(token, active):
        hit = c.at("signatureHelp", 4, units(line[:line.index(token)]))
        assert hit and hit.get("activeParameter", 0) == active, hit
        item, = hit["signatures"]
        return item

    named = signature("c=2", 2)
    assert named == signature("a=3", 0) and named["label"].startswith("calculate("), named
    assert [p["label"] for p in named["parameters"]] == ["a uint", "b uint = 3", "c uint = 4"], named
    assert named["label"].endswith(" req b > 0 ens ret == add((a / b), c)"), named
    outer = signature("4)", 1)
    assert outer["label"] == "add(a uint, b uint) uint" and outer["documentation"] == "Add two numbers.", outer
    assert c.at("signatureHelp", 4, units(line)) is None

    builtin = signature('f"', 0)
    item, = [x for x in c.at("completion", 4, 3) if x["label"] == "puts"]
    assert item["detail"] == builtin["label"] == "puts(s str) uses io", item
    assert item["documentation"] == builtin["documentation"] and item["documentation"] in c.hover(4, 2), item

    call = "main(): _=V.pt(2,3)"
    assert not c.edit("Change", "enum V: pt(uint,uint)\n" + call, 2)
    hit = c.at("signatureHelp", 1, call.index("3"))
    assert hit and hit.get("activeParameter") == 1, hit
    assert hit["signatures"][0]["label"] == "V.pt(uint, uint)", hit

    line = " _=calculate(c=2,"
    err, = c.edit("Change", src + line, 3)
    assert err["code"] == "E010" and "expected `)`" in err["message"], err
    assert signature("c=2", 2) == named
    assert c.at("signatureHelp", 4, len(line)).get("activeParameter", 0) == 0

    call = "main(): _=puts(3)"
    assert not c.edit("Change", "//// Separator.\n/// Local.\nputs(x uint) uint: x\n" + call, 4)
    hover = c.hover(3, call.index("puts"))
    assert "Local." in hover and "Separator" not in hover, hover
    item, = [x for x in c.at("completion", 3, call.index("puts") + 2) if x["label"] == "puts"]
    assert item.get("documentation") == "Local." and item["detail"] == "puts(x uint) uint", item

    src = "make(seed uint):\n move |delta uint| { seed+delta }\nmain():\n delta=3\n"
    line = " cb=make(2); _=cb(delta=delta); build=make; _=build(3)"
    extra = ("\nstruct Box<T>: item T\npack<T>(x T) Box<T>: Box<T>{x}\n"
             "mut task=make(5)\nmut boxed=pack(make(6))")
    assert not c.edit("Change", src + line + extra, 5)
    closure = "<closure(delta) uint>"
    factory = signature("2)", 0)["label"]
    assert factory == f"make(seed uint) {closure}" and factory in c.hover(4, line.index("make"))
    assert signature("3)", 0)["label"] == f"build(uint) {closure}"
    assert f"mut task {closure}" in c.hover(7, 4)
    assert f"mut boxed Box<{closure}>" in c.hover(8, 4)
    assert signature("delta=", 0)["label"] == "cb(delta uint) uint"
    assert c.definition(4, line.index("delta")) == {"uri": URI, "range": span(1, 7, 12)}
    assert c.definition(4, line.rindex("delta")) == {"uri": URI, "range": span(3, 1, 6)}

    src = ("run<F>(task F): task()\ndemo(n uint) uses io:\n"
           " value=move || { n+1 }\n emit=move || { print_u(n) }\n")
    line = " _=run(value); run(emit)"
    assert not c.edit("Change", src + line, 6)
    for arg, tail in (("value", "uint"), ("emit", "uses io")):
        item = signature(arg, 0)
        assert item["parameters"] == [{"label": "task F"}], item
        assert item["label"] == f"run<F>(task F) {tail}", item
        assert item["label"] in c.hover(4, line.index(f"run({arg})"))
    assert not c.edit("Close")


def check_symbols(c, tree):
    line = "struct Point: x,y uint"
    assert not c.edit("Open", line + "\nadd(p Point) uint: p.x+p.y\n", 1)
    params = {"textDocument": {"uri": URI}}
    rows = c.call("textDocument/documentSymbol", params)
    if tree:
        point, fn = rows
        assert point["range"] == span(0, 0, len(line)), point
        rows = [point, *point["children"], fn]
        ranges = [r["selectionRange"] for r in rows]
    else:
        assert [r.get("containerName") for r in rows] == [None, "Point", "Point", None], rows
        assert all(r["location"]["uri"] == URI for r in rows), rows
        ranges = [r["location"]["range"] for r in rows]
    assert [(r["name"], r["kind"]) for r in rows] == [
        ("Point", 23 if tree else 5), ("x", 8), ("y", 8), ("add", 12)
    ], rows
    assert ranges == [span(0, 7, 12), span(0, 14, 15), span(0, 16, 17), span(1, 0, 3)], rows
    if tree:
        tail = '// final🙂"'
        assert not c.edit("Change", f'{line}\n////\n/// Internal helper\npkg  pkg() str: r"first\n{tail}', 2)
        point, fn = c.call("textDocument/documentSymbol", params)
        assert point["range"] == span(0, 0, len(line)), point
        assert fn["range"] == {"start": {"line": 2, "character": 0}, "end": {"line": 4, "character": units(tail)}}, fn
        assert fn["selectionRange"] == span(3, 5, 8), fn
    assert not c.edit("Close")
    assert c.call("textDocument/documentSymbol", params) == []


def _check_sibling(c, root, uri):
    math = (root / "math.qq").as_uri()
    assert not c.edit("Open", "/// Add one.\ninc(x uint) uint: x+1\ndec(x uint) uint: x-1\n", 1, math)
    prefix = ' puts(f"🦦 {math.'
    assert not c.edit("Open", 'main() uses io alloc:\n' + prefix + 'inc(41)}")\n', 1, uri)
    assert c.definition(1, units(prefix) + 1, uri) == {"uri": math, "range": span(1, 0, 3)}
    assert "Add one." in c.hover(1, units(prefix), uri)
    item, = [x for x in c.at("completion", 1, units(prefix) + 2, uri) if x["label"] in {"inc", "dec"}]
    assert item["label"] == "inc" and item["detail"] == "inc(x uint) uint" and item["documentation"] == "Add one.", item
    # A trailing dot and the keyword prefix "in" can both produce parse errors.
    for v, (suffix, want) in enumerate((("", {"inc", "dec"}), ("in", {"inc"})), 2):
        line = "main(): _=math." + suffix
        c.edit("Change", line, v, uri)
        labels = c.labels(0, units(line), uri)
        assert labels & {"inc", "dec"} == want, labels
    line = "main(): _=math.inc("
    c.edit("Change", line, 4, uri)
    item = c.at("signatureHelp", 0, len(line), uri)
    assert item and item["signatures"][0]["label"] == "inc(x uint) uint", item
    assert c.definition(0, line.index("inc"), uri) == {"uri": math, "range": span(1, 0, 3)}
    assert "Add one." in c.hover(0, line.index("inc"), uri)
    line = "probe(math uint): _=math.inc("
    c.edit("Change", "import math\n" + line, 5, uri)
    assert c.at("signatureHelp", 1, len(line), uri) is None
    assert c.definition(1, line.index("inc"), uri) in (None, [])
    assert not c.edit("Close", uri=uri)
    assert not c.edit("Close", uri=math)


def _check_sdk_shadow(c, root, uri):
    local = (root / "math.qq").as_uri()
    sdk = (ROOT / "std/math.qq").as_uri().replace("%2B", "+")
    prefix = "total() uint: math."
    assert not c.edit("Open", prefix + "min_u(2,3)\n", 8, uri)
    for kind, text, version, target, codes in (
        ("Open", 'min_u(a,b uint) str: "local"\n', 1, local, ("E116",)),
        ("Close", "", None, sdk, ()),
    ):
        assert not c.edit(kind, text, version, local)
        c.fmt(local)  # Check the automatic refresh before querying the importer.
        c.check_errors(uri, 8, *codes)
        hit = c.definition(0, units(prefix), uri)
        assert hit and hit["uri"] == target, hit
    assert not c.edit("Close", uri=uri)


def _check_sdk_roots(c, root):
    fake = "struct Vec<T>: ptr *T, len,cap uint\nread(v Vec<uint>) uint: v[0]\n"
    for name in ("vec", "sync", "par"):
        path = ROOT / "std" / (name + ".qq")
        uri, saved = path.as_uri(), path.read_bytes().decode()
        assert not c.edit("Open", saved, 1, uri)
        if name == "vec":
            # Unsaved bytes at a real SDK path get ordinary type checking.
            c.edit("Change", fake, 2, uri)
            c.check_errors(uri, 2, "E116")
            assert not c.edit("Change", saved, 3, uri)
        assert not c.edit("Close", uri=uri)

    # A byte-for-byte match in a user's std directory is still a user module.
    shadow = root / "std" / "vec.qq"
    shadow.parent.mkdir(exist_ok=True)
    shadow.write_text(fake, encoding="utf-8")
    uri = shadow.as_uri()
    c.edit("Open", fake, 1, uri)
    c.check_errors(uri, 1, "E116")
    assert not c.edit("Close", uri=uri)


def _check_transitive(c, root, uri):
    leaf = root / "leaf.qq"
    good = "struct Item: amount uint\nmake() Item: Item{42}\n"
    bad = 'struct Item: amount str\nmake() Item: Item{"42"}\n'
    leaf.write_text(good, encoding="utf-8")
    (root / "bridge.qq").write_text("import leaf\nget() leaf.Item: leaf.make()\n", encoding="utf-8")
    assert not c.edit("Open", "import bridge\ntotal() uint: bridge.get().amount\n", 6, uri)
    assert not c.edit("Open", good, 1, leaf.as_uri())
    # Find the closed bridge through the open caller. Exclude the declaration in leaf.
    refs = c.call("textDocument/references", {
        "textDocument": {"uri": leaf.as_uri()}, "position": {"line": 1, "character": 0},
        "context": {"includeDeclaration": False},
    })
    bridge = (root / "bridge.qq").as_uri().replace("%2B", "+")
    assert refs == [{"uri": bridge, "range": span(1, 22, 26)}], refs
    for kind, text, version, codes in (("Change", bad, 2, ("E116",)), ("Close", "", None, ())):
        assert not c.edit(kind, text, version, leaf.as_uri())
        c.fmt(leaf.as_uri())  # Drain pending diagnostics without asking to recheck main.
        c.check_errors(uri, 6, *codes)
    assert not c.edit("Close", uri=uri)


def _check_visibility(c, root, uri):
    (root / "team").mkdir()
    src = ("shown(x uint) uint: x\npkg shared(x uint) uint: x\n_local(x uint) uint: x\n"
           "pkg struct Box<T>: n T\nBox<T>.get(x T) T: x\nmake() Box<uint>: Box<uint>{1}\n")
    for mod, same in (("parts", True), ("team/parts", False)):
        helper = (root / (mod + ".qq")).as_uri()
        assert not c.edit("Open", src, 1, helper)
        for v, (prefix, name, end, visible) in enumerate((
            ("p.", "shown", "2)", True), ("p.", "_local", "2)", False),
            ("p.make().", "get", "2)", same), ("p.", "shared", "", same),
            ("p.", "shared", "2)", same),
        ), 1):
            start = "main() uint: " + prefix
            text = f"import {mod} as p\n{start}{name}({end}"
            errors = c.edit("Open" if v == 1 else "Change", text, v, uri)
            if end:
                assert [e["code"] for e in errors] == ([] if visible else ["E113"]), errors
            at = len(start)
            assert (name in c.labels(1, at, uri)) == visible
            assert bool(c.definition(1, at, uri)) == bool(c.hover(1, at, uri)) == visible
            assert bool(c.at("signatureHelp", 1, at + len(name) + 1, uri)) == visible
        assert not c.edit("Change", src.replace("pkg shared", "shared"), 2, helper)
        assert c.definition(1, at, uri)["uri"] == helper
        assert not c.edit("Close", uri=uri)
        assert not c.edit("Close", uri=helper)


def _check_locked(c, root, qq, env):
    # Equal hashes share a snapshot, but their live definitions belong to separate files.
    src = "value() uint: 1\n"
    first, second = (root / name / "lib.qq" for name in ("first", "second"))
    for lib in (first, second):
        lib.parent.mkdir()
        lib.write_text(src)
    manifest = root / "qq.toml"
    base = 'name="client"\n[deps]\nb={path="second"}\n'
    live = base + 'a={path="first"}\n'
    manifest.write_text(live)
    subprocess.run([qq, "sync"], cwd=root, env=env, check=True, stdout=subprocess.DEVNULL, timeout=10)
    cached, = Path(env["QQ_CACHE"]).glob("sha256/*/lib.qq")
    uri = (root / "main.qq").as_uri()
    text = "import a\nimport b\nmain(): _=a.value()+b.value()\n"
    assert not c.edit("Open", text, 1, uri)
    for lib in (first, second):
        assert not c.edit("Open", src, 1, lib.as_uri())

    def check(target, line):
        for col, path, row in ((12, target, line), (22, second, 0)):
            hit = c.definition(2, col, uri)
            assert hit == {"uri": path.as_uri(), "range": span(row, 0, 5)}, hit
            if path != cached:
                refs = c.at("references", row, 1, path.as_uri())
                assert refs == [{"uri": uri, "range": span(2, col, col + 5)}], refs

    check(first, 0)
    changed = "\ncount() uint: 2\n"
    assert not c.edit("Change", changed, 2, first.as_uri())
    updated = text.replace("a.value", "a.count")
    errors = c.edit("Change", updated, 2, uri)
    assert not errors, errors
    check(first, 1)

    # Removing just a from the manifest leaves its prior lock entry intact.
    manifest.write_text(base)
    assert not c.edit("Change", text, 3, uri)
    check(cached, 0)
    assert not c.at("references", 1, 1, first.as_uri())
    manifest.write_text(live)
    assert not c.edit("Change", updated, 4, uri)
    check(first, 1)
    # A new module exists only in the editor. The locked snapshot has no such module.
    helper = first.with_name("helper.qq")
    assert not c.edit("Open", changed, 1, helper.as_uri())
    fresh = "import a/helper\nmain(): _=helper.count()\n"
    errors = c.edit("Change", fresh, 5, uri)
    assert not errors, errors
    hit = c.definition(1, 17, uri)
    assert hit == {"uri": helper.as_uri(), "range": span(1, 0, 5)}, hit
    manifest.write_text(base)
    errors = c.edit("Change", fresh + "\n", 6, uri)
    assert errors and errors[0]["code"] == "E108" and "a/helper" in errors[0]["message"], errors
    assert not c.definition(1, 17, uri)
    assert first.read_text() == cached.read_text() == src and not helper.exists()
    for doc in (uri, first.as_uri(), second.as_uri(), helper.as_uri()):
        assert not c.edit("Close", uri=doc)


def check_imports(c, qq, env):
    with tempfile.TemporaryDirectory(prefix="qq lsp +#100% ") as folder:
        root = Path(folder)
        helper = root / "helper.qq"
        uri = (root / "main.qq").as_uri()
        prefix = 'total() uint { _="🙂"; helper.'
        src = "import helper\n" + prefix + "value() }\nmain(): _=total()\n"

        def check_helper(line, label, result="uint", *errors, disk=False):
            # The requests also drain diagnostics queued by the preceding edit.
            hit = c.definition(1, units(prefix) + 1, uri)
            target = helper.as_uri().replace("%2B", "+") if disk else helper.as_uri()
            assert hit == {"uri": target, "range": span(line, 0, 5)}, hit
            tip = c.hover(1, units(prefix) + 1, uri)
            assert tip and f"value() {result}" in tip, tip
            labels = c.labels(1, units(prefix) + 3, uri)
            assert "value" in labels and labels & {"valDisk", "valOpen", "valEdit"} == {label}, labels
            c.check_errors(uri, 1, *errors)

        missing = c.edit("Open", src, 1, uri)
        assert any(d["code"] == "E108" for d in missing), missing
        # A missing helper.qq must not subscribe to the same name in another directory.
        other = root / "unrelated" / helper.name
        other.parent.mkdir()
        snapshot = c.published[uri]
        assert not c.edit("Open", "value() uint: 0\n", 1, other.as_uri())
        assert not c.edit("Close", uri=other.as_uri())
        c.fmt(other.as_uri())
        assert c.published[uri] is snapshot, c.published[uri]
        assert not c.edit("Open", "valOpen() uint: 3\nvalue() uint: 4\n", 1, helper.as_uri())
        check_helper(1, "valOpen")
        assert not c.edit("Change", 'valEdit() uint: 5\n\nvalue() str: "new"\n', 2, helper.as_uri())
        c.send("textDocument/didChange", {"textDocument": {"uri": helper.as_uri(), "version": 1},
                                          "contentChanges": [{"text": "gone() uint: 0\n"}]})
        check_helper(2, "valEdit", "str", "E116")
        helper.write_text("value() uint: 1\nvalDisk() uint: 2\n_hidden() uint: 3\n", encoding="utf-8")
        assert not c.edit("Close", uri=helper.as_uri())
        check_helper(0, "valDisk", disk=True)
        line = "main(): _=helper."
        c.edit("Change", "import helper\n" + line, 2, uri)
        labels = c.labels(1, units(line), uri)
        assert {"value", "valDisk"} <= labels and "_hidden" not in labels, labels
        assert not c.edit("Close", uri=uri)
        _check_sibling(c, root, uri)
        _check_visibility(c, root, uri)
        _check_sdk_shadow(c, root, uri)
        _check_transitive(c, root, uri)
        _check_sdk_roots(c, root)
        _check_locked(c, root, qq, env)
        alias = root / "symlink_alias"
        alias_target = root / "symlink_real"
        alias_target.mkdir()
        alias.symlink_to(alias_target, target_is_directory=True)
        _check_locked(c, alias, qq, env)


def check_analysis_limits(c):
    with tempfile.TemporaryDirectory(prefix="qq lsp limits ") as folder:
        root = Path(folder)

        def expect_limit(name, source):
            uri = (root / (name + ".qq")).as_uri()
            errors = c.edit("Open", source, 1, uri)
            assert len(errors) == 1 and errors[0]["code"] == "E001", errors
            assert "editor analysis limit exceeded" in errors[0]["message"], errors
            assert not c.edit("Close", uri=uri)

        expect_limit("large_open", "//" + "x" * 1_048_576)

        (root / "huge.qq").write_text("//" + "x" * 1_048_576, encoding="utf-8")
        expect_limit("large_root", "import huge\nmain(): _=0\n")

        for i in range(256):
            source = f"import graph_{i + 1}\n" if i < 255 else "value() uint: 1\n"
            (root / f"graph_{i}.qq").write_text(source, encoding="utf-8")
        expect_limit("wide_root", "import graph_0\nmain(): _=0\n")

        for i in range(10):
            next_import = f"import bytes_{i + 1}\n" if i < 9 else ""
            (root / f"bytes_{i}.qq").write_text(next_import + "//" + "x" * 900_000, encoding="utf-8")
        expect_limit("bytes_root", "import bytes_0\nmain(): _=0\n")

        helper = root / "small.qq"
        helper.write_text("value() uint: 7\n", encoding="utf-8")
        uri = (root / "normal_root.qq").as_uri()
        prefix = "main() uint: small."
        assert not c.edit("Open", "import small\n" + prefix + "value()\n", 1, uri)
        assert c.definition(1, len(prefix) + 1, uri) == {"uri": helper.as_uri(), "range": span(0, 0, 5)}
        assert not c.edit("Close", uri=uri)


ANALYSIS_KEYS = {
    "Function": "name", "Estimated frame bytes": "frame_est_bytes",
    "Estimated stack bytes": "stack_est_bytes", "Allocation sites": "alloc_sites",
    "Reallocation sites": "realloc_sites", "Inferred effects": "inferred_effects",
    "Returns owning value": "return_owning", "Return borrows": "return_from",
    "Arena sources": "arena_from", "May mutate": "may_mutate", "May store": "may_store",
    "Takes ownership": "takes_ownership", "Scalar writes only": "scalar_only",
    "Returned field": "return_field", "Indirect calls": "has_indirect_call",
    "External calls": "calls_extern", "Checked return type": "return_type",
}


def function_analysis(tip):
    rows = {}
    for line in (tip or "").splitlines():
        if not line.startswith("| ") or not line.endswith("` |"):
            continue
        label, value = line[2:-2].split(" | ", 1)
        if label in ANALYSIS_KEYS:
            rows[ANALYSIS_KEYS[label]] = json.loads(value.strip("` "))
    return rows


def check_function_analysis(c, qq, env):
    with tempfile.TemporaryDirectory(prefix="qq hover +🙂 ") as folder:
        root = Path(folder)
        oracle = root / "oracle"
        oracle.mkdir()
        source = ("import helper\n/// Return the original view.\nkeep(x str) str:x\n"
                  "struct Holder: value str\nHolder.set(s str): value=s\nHolder.get() str: value\n"
                  "struct Counter: value uint\nCounter.bump(): value+=1\n"
                  "reserve(n uint) Buf uses alloc: str.buf_with_cap(n)\n"
                  "consume(use b Buf) uint uses alloc: b.len\n"
                  "cleanup(n uint) uint uses alloc:\n use b=str.buf_with_cap(n)\n b.len\n"
                  "scratch(n uint) uses alloc: trust { free(realloc(alloc(n),n+1)) }\n"
                  "apply(cb fn(uint) uint) uint:(cb)(1)\n"
                  "identity<T>(x T) T:x\n"
                  "recur(n uint) uint: if n==0: 0 else: recur(n-1)\n"
                  "main() uses alloc:\n _=identity<uint>(2)\n _=identity<str>(\"text\")\n"
                  ' use b=reserve(16)\n _="🙂é"; _=keep("live"); _=helper.read(1)\n')
        dependency = "read(x uint) uint:x\n"
        for folder in (root, oracle):
            (folder / "helper.qq").write_text(dependency, encoding="utf-8")
        entry = root / "analysis.qq"
        entry.write_text(source, encoding="utf-8")
        uri = entry.as_uri()

        def report(command, name):
            if not name.startswith(("analysis.", "helper.", "str.")):
                name = "analysis." + name
            args = [qq, command, *(["--fn", name] if command == "cost" else [name, "--full"]),
                    "--json", "analysis.qq"]
            result = subprocess.run(args, cwd=oracle, env=env, capture_output=True, text=True, timeout=15)
            assert result.returncode == 0 and not result.stderr, (args, result.stdout, result.stderr)
            row = json.loads(result.stdout)
            return row["functions"][0] if command == "cost" else row

        def expect(text, fragment, name, occurrence=0):
            (oracle / "analysis.qq").write_text(text, encoding="utf-8")
            start = -1
            for _ in range(occurrence + 1):
                start = text.index(fragment, start + 1)
            line = text[:start].count("\n")
            col = units(text[:start].rsplit("\n", 1)[-1])
            tip = c.hover(line, col, uri)
            actual = function_analysis(tip)
            full, cost = report("ownership", name), report("cost", name)
            for key in ("name", "frame_est_bytes", "stack_est_bytes", "alloc_sites", "realloc_sites",
                        "inferred_effects", "has_indirect_call", "calls_extern"):
                assert full[key] == cost[key], (name, key, full, cost)
            always = {"name", "frame_est_bytes", "stack_est_bytes", "return_owning"}
            expected = {key: full[key] for key in ANALYSIS_KEYS.values() if key in full
                        and (key in always or full[key] not in (0, False, []))}
            assert actual == expected, (name, actual, expected, tip)
            assert function_analysis(c.hover(line, col, uri)) == actual
            return actual

        assert not c.edit("Open", source, 1, uri)
        for fragment, name in (("keep(x", "keep"), ("set(s", "Holder.set"), ("get()", "Holder.get"),
                               ("bump()", "Counter.bump"), ("reserve(n", "reserve"),
                               ("consume(use", "consume"), ("cleanup(n", "cleanup"),
                               ("scratch(n", "scratch"), ("apply(cb", "apply"), ("recur(n", "recur"),
                               ("identity<uint>", "analysis.identity<uint>"),
                               ("identity<str>", "analysis.identity<str>"),
                               ("buf_with_cap", "str.buf_with_cap")):
            expect(source, fragment, name)
        assert "Return the original view." in c.hover(2, 0, uri)
        generic_line = source[:source.index("identity<T>")].count("\n")
        assert not function_analysis(c.hover(generic_line, 0, uri))
        before = expect(source, 'keep("live")', "keep")
        updated = source.replace("keep(x str) str:x", "keep(x str) str:\n pad byte[64]\n _=pad[0]\n x")
        assert not c.edit("Change", updated, 2, uri)
        assert expect(updated, 'keep("live")', "keep")["frame_est_bytes"] > before["frame_est_bytes"]
        assert entry.read_text(encoding="utf-8") == source
        invalid = updated.replace(" _=pad[0]", " _=missing")
        assert c.edit("Change", invalid, 3, uri)
        assert not function_analysis(c.hover(2, 0, uri))
        assert c.edit("Change", updated + "broken(\n", 4, uri)
        assert not function_analysis(c.hover(2, 0, uri))
        assert not c.edit("Change", source, 5, uri)
        assert expect(source, 'keep("live")', "keep") == before
        imported = expect(source, "read(1)", "helper.read")
        helper_uri = (root / "helper.qq").as_uri()
        assert not c.edit("Open", dependency, 1, helper_uri)
        dependency = "read(x uint) uint:\n pad byte[64]\n _=pad[0]\n x\n"
        (oracle / "helper.qq").write_text(dependency, encoding="utf-8")
        assert not c.edit("Change", dependency, 2, helper_uri)
        assert expect(source, "read(1)", "helper.read")["frame_est_bytes"] > imported["frame_est_bytes"]
        assert not c.edit("Close", uri=helper_uri)
        (oracle / "helper.qq").write_text("read(x uint) uint:x\n", encoding="utf-8")
        assert expect(source, "read(1)", "helper.read") == imported
        assert not c.edit("Close", uri=uri)


def check_borrow(c, related):
    def where(line, prefix, token):
        return span(line, units(prefix), units(prefix + token))

    def note(line, prefix, token, message):
        location = {"uri": URI, "range": where(line, prefix, token)}
        return {"location": location, "message": message}

    head = "f(flag bool):\r\n x=1\r\n y=2\r\n"
    read = ' _="é🔥"; _=*'
    # Equal byte lengths, different UTF-16 columns in opposite directions.
    for v, (a, b) in enumerate((("🙂", "abcd"), ("abcd", "🙂")), 1):
        decl, write = f' _="{a}"; ', f'  _="{b}"; '
        src = (head + decl + "held=if flag: &x else: &y\r\n if flag:\r\n"
               + write + "x=3\r\n else:\r\n  y=4\r\n x=5\r\n" + read + "held\r\n")
        diag, = c.edit("Open" if v == 1 else "Change", src, v)
        assert diag["code"] == "E130" and diag["range"] == where(9, read, "held"), diag
        if related:
            assert diag["relatedInformation"] == [
                note(5, write, "x", "Borrow invalidated here"),
                note(3, decl, "held", "View declared here"),
            ], diag
        else:
            assert "relatedInformation" not in diag, diag
    other = "file:///tmp/other/qq%20editor.qq"
    assert not c.edit("Open", "import std/str\nother() uint: 1\n", 1, other)
    assert c.edit("Save", v=2) == [diag]
    assert not c.edit("Close", uri=other)
    diag, = c.edit("Change", "run(s []*uint): for p in s: s[0]=p\n", 3)
    assert diag["code"] == "E130" and "relatedInformation" not in diag, diag
    assert not c.edit("Change", "f(): _=1", 4)
    assert not c.edit("Close")


def check_fixes(c):
    def fixes(uri, version, diagnostics, **filters):
        params = {"textDocument": {"uri": uri}, "range": diagnostics[0]["range"],
                  "context": {"diagnostics": diagnostics, **filters}}
        results = []
        for action in c.call("textDocument/codeAction", params) or []:
            assert action["kind"] == "quickfix" and action["title"], action
            diagnostic, = action["diagnostics"]
            assert diagnostic in diagnostics
            change, = action["edit"]["documentChanges"]
            assert change["textDocument"] == {"uri": uri, "version": version}, change
            results.append(sorted((e["newText"], e["range"]) for e in change["edits"]))
        return sorted(results)

    prefix = 'main() { _="π🙂"; _='
    src = 'word() str!empty: "ab"\r\n' + prefix + 'word()[0] }\r\n'
    indexed = c.edit("Open", src, 4)
    assert [d["code"] for d in indexed] == ["E112"], indexed
    col = units(prefix)
    group = [[("(", span(1, col, col)), ("?)", span(1, col + 6, col + 6))]]
    assert fixes(URI, 4, indexed, only=["quickfix"]) == group
    assert not fixes(URI, 4, indexed, only=["source.fixAll"])
    assert not fixes(URI, 4, indexed, only=["quickfix", None])

    other = (ROOT / "bench" / "qq editor.qq").as_uri()
    shared = c.edit("Open", 'send()!busy { puts("retry"); fail closed }\n', 8, other)
    assert {d["code"] for d in shared} == {"E104", "E105"}, shared
    at = span(0, 11, 11)
    assert fixes(other, 8, shared) == [[(" uses io", at)], [("|closed", at)]]
    c.send("textDocument/didChange", {"textDocument": {"uri": URI, "version": 3},
                                      "contentChanges": [{"text": "main(): _=0"}]})
    assert fixes(URI, 4, indexed) == group
    assert not c.edit("Change", "import std/os\n" + src.replace("word()[0]", "42"), 5)
    assert not fixes(URI, 5, indexed)
    imported = c.edit("Change", "import std/os\r\n" + src, 9, other)
    assert [d["code"] for d in imported] == ["E112"], imported
    assert fixes(other, 9, imported) == [[("(", span(2, col, col)), ("?)", span(2, col + 6, col + 6))]]
    manual = c.edit("Change", 'send()!busy { _="retry".ptr; fail closed }\n', 10, other)
    assert {d["code"] for d in manual} == {"E104", "E105"} and fixes(other, 10, manual) == [[("|closed", at)]], manual

    for version, (code, source, typo, name) in enumerate((
        ("E115", 'struct R: label str, count uint\r\nf() R: R{label="é中🙂" coutn=3}', "coutn", "count"),
        ("E115", 'struct R: label str, count uint\r\nf() R: R{label="🙂π🙂e\u0301😀" coun=3}', "coun", "count"),
        ("E107", "enum E: Ready, Done\nf() E: .Raedy", "Raedy", "Ready"),
        ("E108", "f(total ?uint) uint {\nif value=total {\nvaleu\n} else: 1\n}", "valeu", "value"),
        ("E109", "struct R: count uint\nf(t R) uint: t.counnt", "counnt", "count"),
        ("E109", "f(arr uint[2]) uint: (arr.\nlne)", "lne", "len"),
        ("E017", 'peek() byte:{ // π🙂\r\n buf byte[2]=[1,2]\r\n buf[0]\r\n}\r\n', ":", " "),
        ("E017", 'main() {\r\n _="π🙂"; ready=true; x=8; _=if ready:{x >>= 1; x} else { 0 } }\r\n', ":", " "),
        ("E017", 'main() { _="π🙂"; ready=true; x=8; _=if ready: {\r\n assert(x>0)\r\n x >>= 1\r\n x\r\n} else { 0 } }\r\n', ":", ""),
    ), 6):
        errors = c.edit("Change", source, version)
        assert [d["code"] for d in errors] == [code], errors
        before = source[:source.rindex(typo)]
        col = units(before.rsplit("\n", 1)[-1])
        at = span(before.count("\n"), col, col + len(typo))
        assert errors[0]["range"] == at, errors
        assert fixes(URI, version, errors) == [[(name, at)]], errors
        assert not fixes(URI, version, errors, only=["source.fixAll"])
    version += 1
    ambiguous = c.edit("Change", "struct R: cat,car uint\nf() R: R{cap=1}", version)
    assert ambiguous[0]["code"] == "E115" and not fixes(URI, version, ambiguous)
    assert not c.edit("Close", uri=other)
    assert not c.edit("Close")


def benchmark(c, n):
    src = "".join(f"f{i:04d}(x uint) uint: x+{i}\n" for i in range(800)) + "main(): _=f0001(1)\n"
    changed = src.replace("x+500", "x+900", 1)
    assert not c.edit("Open", src)
    for cmd in ("hover", "save", "change"):
        times = []
        for i in range(n):
            start = time.perf_counter_ns()
            if cmd == "hover":
                assert "uint" in c.hover(799 - i % 3, 1)
            elif cmd == "save":
                assert not c.edit("Save")
            else:
                assert not c.edit("Change", src if i % 2 else changed)
            times.append(time.perf_counter_ns() - start)
        print(json.dumps({"command": cmd, "requests": n, "median_ns": statistics.median(times)}))


def run(qq, version, client=None, quickfix=False, n=0):
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory() as cache, stdio_process([qq, "lsp"], env=dict(env, QQ_CACHE=cache)) as proc:
        c = Client(proc)
        init = c.call("initialize", {"capabilities": client or {}})
        assert init["serverInfo"]["version"] == version, init["serverInfo"]
        caps = init["capabilities"]
        assert caps["textDocumentSync"] == {"openClose": True, "change": 2}
        assert caps.get("positionEncoding", "utf-16") == "utf-16"
        c.send("initialized", {})
        text = (client or {}).get("textDocument", {})
        check_borrow(c, text.get("publishDiagnostics", {}).get("relatedInformation", False))
        if client is None or "documentSymbol" in text:
            assert caps["documentSymbolProvider"], caps
            check_symbols(c, "documentSymbol" in text)
        if quickfix:
            assert caps["codeActionProvider"]["codeActionKinds"] == ["quickfix"], caps
            check_fixes(c)
        else:
            assert not caps.get("codeActionProvider"), caps
        if client is None:
            assert caps["definitionProvider"] is True or isinstance(caps["definitionProvider"], dict), caps
            assert caps["referencesProvider"] and caps["documentHighlightProvider"], caps
            assert isinstance(caps["completionProvider"], dict), caps
            check(c)
            check_analysis_limits(c)
            check_imports(c, qq, dict(env, QQ_CACHE=cache))
            check_function_analysis(c, qq, dict(env, QQ_CACHE=cache))
            check_bindings(c)
            assert {"(", ","} <= set(caps["signatureHelpProvider"]["triggerCharacters"]), caps
            check_signatures(c)
            print("LSP session checks passed", flush=True)
        if n:
            benchmark(c, n)
        assert c.call("shutdown", None) is None
        c.send("exit", None)
        assert not c.pending, c.pending[:500]


def invoke(qq, root, *args, code=0, user=None):
    cache = root / "cache"
    cache.mkdir(exist_ok=True)
    env = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_CACHE=str(cache))
    options = {"cwd": root, "env": env, "capture_output": True, "text": True,
               "stdin": subprocess.DEVNULL, "timeout": 60}
    if user is not None:
        options["user"] = user
    result = subprocess.run([str(qq), *map(str, args)], **options)
    assert result.returncode == code, (args, result.returncode, result.stdout, result.stderr)
    assert result.stderr == "", (args, result.stderr)
    return result.stdout


def report(qq, root, *args, code=0, user=None):
    return json.loads(invoke(qq, root, "refactor", *args, "--json", code=code, user=user))


def apply(edits, originals):
    changed = dict(originals)
    last = {path: len(text) for path, text in originals.items()}
    for edit in edits:
        path = Path(edit["file"])
        assert path in originals, edit
        start, end = edit["p"]
        assert 0 <= start <= end <= last[path], edit
        changed[path] = changed[path][:start] + edit["s"].encode() + changed[path][end:]
        last[path] = start
    return changed


def check_extraction(qq, root):
    cases = (
        ('main() uses io { _="🦘é"; a=3; b=4; print_u((b+a)*2) }\r\n',
         "b+a", "14\n", b"calc(b, a)", b"calc(b uint, a uint) uint"),
        ("main() uses io { n byte=255; print_u(n as uint) }\n", "255", "255\n",
         b"calc()", b"calc() byte"),
        ("main() uses io { x=0; _=false&&(10/x>0); print_u(x) }\n",
         "10/x>0", "0\n", b"calc(x)", b"calc(x uint) bool"),
        ("const K=2\nf(n word) word:n*K\nmain() uses io:print_u(f(7) as uint)\n",
         "n*K", "14\n", b"calc(n)", b"calc(n word) word"),
        ("f(x i16) bool:0<x<10\nmain():assert(f(5))\n",
         "0<x<10", "", b"calc(x)", b"calc(x i16) bool"),
        ("f(x byte) bool:x in (1,2,3)\nmain():assert(f(2))\n",
         "x in (1,2,3)", "", b"calc(x)", b"calc(x byte)"),
        ("f(x f32) f32:(x+1.5)*2.0\nmain():assert(f(2.0)==7.0)\n",
         "x+1.5", "", b"calc(x)", b"calc(x f32) f32"),
        ("f(a uint) uint:(a+2)*3\nmain() uses io:print_u(f(4))\n",
         "(a+2)", "18\n", b"calc(a)", b"calc(a uint) uint"),
        ("f(a uint) uint:(a+\n 2)*3\nmain() uses io:print_u(f(4))\n",
         "a+\n 2", "18\n", b"calc(a)", b"calc(a uint) uint"),
        ("f(n byte) uint:(n+1) as uint\nmain() uses io:print_u(f(255))\n",
         "1", "0\n", b"calc()", b"calc() byte"),
    )
    for index, (text, needle, expected, call, signature) in enumerate(cases):
        case = root / f"extract_{index}"
        case.mkdir()
        source = case / "main.qq"
        original = text.encode()
        source.write_bytes(original)
        invoke(qq, case, "check", source.name)
        before = invoke(qq, case, "run", "-t", "interp", source.name)
        assert before == expected, (index, before, expected)
        start = original.index(needle.encode())
        end = start + len(needle.encode())
        args = ("extract", source.name, str(start), str(end), "calc")
        preview = report(qq, case, *args)
        assert preview == report(qq, case, *args, "--dry-run")
        assert not preview["written"] and len(preview["edits"]) == 2, preview
        changed = apply(preview["edits"], {source: original})[source]
        assert source.read_bytes() == original
        assert changed[start:start + len(call)] == call, changed
        assert signature in changed[start + len(call):], changed
        invoke(qq, case, "check", source.name)
        written = report(qq, case, *args, "--write")
        assert written == dict(preview, written=True), written
        assert source.read_bytes() == changed
        invoke(qq, case, "check", source.name)
        after = invoke(qq, case, "run", "-t", "interp", source.name)
        assert after == before, (index, before, after)

    rejected = (
        ("f(a,b uint) uint:a+b*3\n", "a+b", "calc"),
        ("f(value uint) uint:value+1\n", "alue", "calc"),
        ('main() uses alloc {x=2;_=f"value={x+1}"}\n', "x+1", "calc"),
        ("f(x uint=1+2) uint:x\nmain():_=f()\n", "1+2", "calc"),
        ("f(x uint) uint req x>0:x\n", "x>0", "calc"),
        ("f<T>(x T) T:x+1\nmain():_=f(2)\n", "x+1", "calc"),
        ("f(x uint) uint:trust { x+1 }\n", "x+1", "calc"),
        ("f(x uint) uint {cb=|y uint|x+y;cb(2)}\n", "x+y", "calc"),
        ("mut hits uint=0\nf() uint uses state:hits+1\n", "hits+1", "calc"),
        ("f() uint:1\ng() uint:f()+1\n", "f()+1", "calc"),
        ("f(p *uint) uint uses mem:*p+1\n", "*p+1", "calc"),
        ("f(xs []uint) uint:xs[0]+1\n", "xs[0]+1", "calc"),
        ("struct R:n uint\nf(r R) uint:r.n+1\n", "r.n+1", "calc"),
        ("f(calc uint) uint:calc+1\n", "calc+1", "calc"),
        ("f(x uint) uint:x+1\n", "x+1", "if"),
        ("f(x uint) uint:x+1\n", "x+1", "main"),
        ("side(x uint) uint:x\nf() uint:side(1)+1\n", "side(1)+1", "calc"),
        ("f(x uint) uint:x+1\n", "x+", "calc"),
    )
    for index, (text, needle, name) in enumerate(rejected):
        case = root / f"reject_{index}"
        case.mkdir()
        source = case / "main.qq"
        original = text.encode()
        source.write_bytes(original)
        invoke(qq, case, "check", source.name)
        start = original.index(needle.encode())
        result = report(qq, case, "extract", source.name, str(start),
                        str(start + len(needle.encode())), name, "--write", code=1)
        assert not result["ok"] and result["err"], (index, result)
        assert source.read_bytes() == original

    case = root / "workspace_capture"
    case.mkdir()
    helper, entry = case / "helper.qq", case / "main.qq"
    before = {
        helper: b"old(x uint) uint:x+1\n",
        entry: b"import helper.*\nmain() uses io:print_u(1)\n",
    }
    for path, text in before.items():
        path.write_bytes(text)
    invoke(qq, case, "check", entry.name)
    start = before[helper].index(b"x+1")
    result = report(qq, case, "extract", helper.name, str(start), str(start + 3),
                    "print_u", "--write", code=1)
    assert not result["ok"] and result["err"], result
    assert all(path.read_bytes() == text for path, text in before.items())

def check_rename_and_rollback(qq, root):
    root.chmod(0o755)
    case = root / "cli_rename"
    case.mkdir()
    helper, entry = case / "helper.qq", case / "main.qq"
    originals = {
        helper: b"old(x uint) uint:x+1\r\n",
        entry: "import helper.*\r\nmain() uses io:print_u(old(2))\r\n".encode(),
    }
    for path, text in originals.items():
        path.write_bytes(text)
    assert invoke(qq, case, "run", "-t", "interp", entry.name) == "3\n"
    args = ("rename", helper.name, "1", "renamed")
    preview = report(qq, case, *args)
    assert len(preview["edits"]) == 2, preview
    changed = apply(preview["edits"], originals)
    assert all(path.read_bytes() == text for path, text in originals.items())
    assert changed[helper] == originals[helper].replace(b"old", b"renamed")
    assert changed[entry] == originals[entry].replace(b"old", b"renamed")
    for invalid, status in (
        (("extract", helper.name, "-1", "2", "calc"), 2),
        (("extract", helper.name, "0", "18446744073709551616", "calc"), 2),
        (("rename", helper.name, "1", "bad name"), 1),
        (("rename", helper.name, "1", "renamed", "--write", "--dry-run"), 2),
        (("rename", helper.name, "1"), 2),
    ):
        result = report(qq, case, *invalid, code=status)
        assert not result["ok"] and (result.get("err") or result.get("errors")), result
        assert all(path.read_bytes() == text for path, text in originals.items())
    if os.name == "posix":
        link = case / "linked.qq"
        link.symlink_to(helper.name)
        result = report(qq, case, "rename", link.name, "1", "renamed", code=1)
        assert not result["ok"] and result["err"], result
        assert all(path.read_bytes() == text for path, text in originals.items())
    written = report(qq, case, *args, "--write")
    assert written == dict(preview, written=True), written
    assert all(path.read_bytes() == text for path, text in changed.items())
    invoke(qq, case, "check", entry.name)
    assert invoke(qq, case, "run", "-t", "interp", entry.name) == "3\n"

    if os.name != "posix":
        return
    blocked = root / "rollback"
    blocked.mkdir(mode=0o777)
    blocked.chmod(0o777)
    (blocked / "cache").mkdir(mode=0o777)
    (blocked / "cache").chmod(0o777)
    helper, entry = blocked / "helper.qq", blocked / "main.qq"
    before = {
        helper: b"old(x uint) uint:x+1\n",
        entry: b"import helper.*\nmain() uses io:print_u(old(2))\n",
    }
    for path, text in before.items():
        path.write_bytes(text)
    helper.chmod(0o666)
    entry.chmod(0o444)
    user = None
    run_qq = qq
    if os.name == "posix" and os.geteuid() == 0:
        import pwd
        import shutil
        user = pwd.getpwnam("nobody").pw_uid
        if not all((p.stat().st_mode & 0o111) == 0o111 for p in [qq, *qq.parents]):
            run_qq = root / "qq_nobody"
            shutil.copy2(qq, run_qq)
            run_qq.chmod(0o755)
    result = report(run_qq, blocked, "rename", helper.name, "1", "renamed", "--write",
                    code=1, user=user)
    assert not result["ok"] and "write failed" in result["err"], result
    assert Path(result["file"]) == entry.resolve() and result["rollback_failed"] == [], result
    assert all(path.read_bytes() == text for path, text in before.items())


RENAME_CAPABILITIES = {"workspace": {"workspaceEdit": {"documentChanges": True}}}
VIRTUAL_RENAME = "untitled:rename.qq"


def _rename_position(text, needle, occurrence=0):
    pos = -1
    for _ in range(occurrence + 1):
        pos = text.index(needle, pos + 1)
    before = text[:pos]
    return {"line": before.count("\n"), "character": units(before.rsplit("\n", 1)[-1])}


def _rename_offset(text, pos):
    lines = text.splitlines(keepends=True)
    prefix = "".join(lines[:pos["line"]])
    line = lines[pos["line"]] if pos["line"] < len(lines) else ""
    encoded = line.encode("utf-16-le")
    return len(prefix) + len(encoded[:pos["character"] * 2].decode("utf-16-le"))


def _rename(c, text, needle, new_name, uri=VIRTUAL_RENAME, occurrence=0):
    return c.request_raw("textDocument/rename", {
        "textDocument": {"uri": uri}, "position": _rename_position(text, needle, occurrence), "newName": new_name,
    })


def _apply_rename_plan(reply, sources, versions):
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
        edits = [(_rename_offset(text, edit["range"]["start"]), _rename_offset(text, edit["range"]["end"]), edit["newText"])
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
def _rename_client(qq, cache, capabilities=RENAME_CAPABILITIES, expected_stderr=b""):
    options = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_CACHE=str(cache))
    with stdio_process([str(qq), "lsp"], env=options, expected_stderr=expected_stderr) as proc:
        c = Client(proc)
        init = c.call("initialize", {"capabilities": capabilities})
        assert bool(init["capabilities"].get("renameProvider")) == bool(capabilities), init
        c.send("initialized", {})
        yield c
        assert c.call("shutdown", None) is None
        c.send("exit", None)


@contextmanager
def _rename_workspace(qq, cache, files, mode="folders", expected_stderr=b""):
    cache.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rename-workspace-", dir=cache.parent) as tmp:
        root = Path(tmp).resolve()
        for name, text in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode())
        params = {"capabilities": RENAME_CAPABILITIES}
        if mode == "folders":
            params["workspaceFolders"] = [{"uri": root.as_uri(), "name": "test"}]
        elif mode == "uri":
            params["rootUri"] = root.as_uri()
        env = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_CACHE=str(cache))
        with stdio_process([str(qq), "lsp"], cwd=root, env=env, expected_stderr=expected_stderr) as proc:
            c = Client(proc)
            assert c.call("initialize", params)["capabilities"]["renameProvider"]
            c.send("initialized", {})
            yield root, c
            assert c.call("shutdown", None) is None
            c.send("exit", None)
        assert all((root / name).read_bytes() == text.encode() for name, text in files.items())


def _check_rename_local(c):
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
        assert not c.edit("Open", source, v=version, uri=VIRTUAL_RENAME)
        at = _rename_position(source, needle)
        prepared = c.call("textDocument/prepareRename", {"textDocument": {"uri": VIRTUAL_RENAME}, "position": at})
        assert prepared["placeholder"] == old, prepared
        assert source[_rename_offset(source, prepared["range"]["start"]):_rename_offset(source, prepared["range"]["end"])] == old
        reply = _rename(c, source, needle, new_name)
        changed = _apply_rename_plan(reply, {VIRTUAL_RENAME: source}, {VIRTUAL_RENAME: version})[VIRTUAL_RENAME]
        expected = source.replace(old, new)
        assert changed == expected, (source, reply, changed, expected)
        assert not c.edit("Change", changed, v=version + 100, uri=VIRTUAL_RENAME)
        after = _rename_position(changed, new)
        assert c.call("textDocument/prepareRename", {"textDocument": {"uri": VIRTUAL_RENAME}, "position": after})["placeholder"] == new
        c.edit("Close", uri=VIRTUAL_RENAME)


def _check_rename_rejections(c):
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
        assert not c.edit("Open", source, v=1, uri=VIRTUAL_RENAME)
        answer = _rename(c, source, needle, new_name)
        assert answer.get("error", {}).get("code") == -32803, answer
        assert c.call("textDocument/prepareRename", {"textDocument": {"uri": VIRTUAL_RENAME},
                                                     "position": _rename_position(source, needle)}) is not None
        c.edit("Close", uri=VIRTUAL_RENAME)
    # Imported virtual roots support parsing but have no import-resolution base.
    source = "import missing\nf() uint: 1\ng() uint: f()\n"
    assert not c.edit("Open", source, v=1, uri=VIRTUAL_RENAME)
    answer = _rename(c, source, "f() uint", "fresh")
    assert answer.get("error", {}).get("code") == -32803, answer
    assert c.call("textDocument/prepareRename", {"textDocument": {"uri": VIRTUAL_RENAME},
                                                 "position": _rename_position(source, "f() uint")}) is None
    assert c.fmt(uri=VIRTUAL_RENAME)
    c.edit("Close", uri=VIRTUAL_RENAME)
    source = 'f(x uint) uint { _="🦘"; x }\n'
    assert not c.edit("Open", source, v=1, uri=VIRTUAL_RENAME)
    for name in ("", "_", "if", "two words", "1x", "x-y", "🦘"):
        answer = _rename(c, source, "x }", name)
        assert answer.get("error", {}).get("code") == -32803, answer
    inside_surrogate = _rename_position(source, "🦘")
    inside_surrogate["character"] += 1
    answer = c.request_raw("textDocument/rename", {"textDocument": {"uri": VIRTUAL_RENAME},
                                                   "position": inside_surrogate, "newName": "name"})
    assert answer.get("error", {}).get("code") == -32602, answer
    c.edit("Close", uri=VIRTUAL_RENAME)


def _check_rename_imports(c, cwd):
    helper = cwd / "helper.qq"
    entry = cwd / "main.qq"
    original_helper = "leaf(n uint) uint: n+1\n"
    original_entry = "import helper as h\nmain(): assert(h.leaf(n=2)==3)\n"
    helper.write_text(original_helper)
    entry.write_text(original_entry)
    source = original_entry.replace("2", "4").replace("3", "5")
    assert not c.edit("Open", source, v=7, uri=entry.as_uri())
    reply = _rename(c, source, "leaf", "next", uri=entry.as_uri())
    changed = _apply_rename_plan(reply, {entry.as_uri(): source, helper.as_uri(): original_helper},
                                 {entry.as_uri(): 7, helper.as_uri(): None})
    assert changed == {entry.as_uri(): source.replace("leaf", "next"),
                       helper.as_uri(): original_helper.replace("leaf", "next")}, changed
    assert helper.read_text() == original_helper and entry.read_text() == original_entry
    # Opening a second snapshot gives every edited file a document version.
    assert not c.edit("Open", original_helper, v=-4, uri=helper.as_uri())
    reply = _rename(c, original_helper, "leaf", "next", uri=helper.as_uri())
    _apply_rename_plan(reply, {entry.as_uri(): source, helper.as_uri(): original_helper},
                       {entry.as_uri(): 7, helper.as_uri(): -4})
    c.edit("Close", uri=helper.as_uri())
    c.edit("Close", uri=entry.as_uri())
    source = 'import std/str\nmain() uses alloc: _=str.repeat("x",2)\n'
    assert not c.edit("Open", source, v=1, uri=entry.as_uri())
    prepared = c.call("textDocument/prepareRename", {"textDocument": {"uri": entry.as_uri()},
                                                     "position": _rename_position(source, "repeat")})
    assert prepared is None, prepared
    answer = _rename(c, source, "repeat", "other", uri=entry.as_uri())
    assert answer.get("error", {}).get("code") == -32803, answer
    c.edit("Close", uri=entry.as_uri())


def _check_path_dependency_rename(qq, cache, expected_stderr=b""):
    with tempfile.TemporaryDirectory(prefix="rename-path-dep-", dir=cache.parent) as tmp:
        root = Path(tmp).resolve()
        app, beta = root / "app", root / "beta"
        app.mkdir()
        beta.mkdir()
        (beta / "qq.toml").write_text('name="beta"\n', encoding="utf-8")
        (beta / "lib.qq").write_text("old() uint:1\n", encoding="utf-8")
        source = "import beta\nmain():_=beta.old()\n"
        entry = app / "main.qq"
        entry.write_text(source, encoding="utf-8")
        (app / "qq.toml").write_text('name="app"\n[deps]\nbeta={path="../beta"}\n', encoding="utf-8")
        env = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_CACHE=str(cache))
        sync = subprocess.run([str(qq), "sync"], cwd=app, env=env, capture_output=True,
                              timeout=20)
        assert sync.returncode == 0 and sync.stderr == expected_stderr, sync.stderr
        params = {"capabilities": RENAME_CAPABILITIES, "rootUri": app.as_uri(),
                  "workspaceFolders": [{"uri": app.as_uri(), "name": "app"}]}
        with stdio_process([str(qq), "lsp"], cwd=app, env=env, expected_stderr=expected_stderr) as proc:
            c = Client(proc)
            assert c.call("initialize", params)["capabilities"]["renameProvider"]
            c.send("initialized", {})
            uri = entry.as_uri()
            assert not c.edit("Open", source, v=1, uri=uri)
            position = _rename_position(source, "old")
            target = (beta / "lib.qq").as_uri()
            assert c.definition(position["line"], position["character"], uri) == {
                "uri": target, "range": span(0, 0, 3),
            }
            prepared = c.call("textDocument/prepareRename", {"textDocument": {"uri": uri},
                                                               "position": position})
            assert prepared is None, prepared
            reply = c.request_raw("textDocument/rename", {
                "textDocument": {"uri": uri}, "position": position, "newName": "fresh",
            })
            assert reply.get("error", {}).get("code") == -32803, reply
            assert reply["error"]["message"] == "position has no editable symbol", reply
            c.edit("Close", uri=uri)
            assert c.call("shutdown", None) is None
            c.send("exit", None)


def _check_closed_workspace_references(qq, cache, expected_stderr=b""):
    with tempfile.TemporaryDirectory(prefix="refs-workspace-", dir=cache.parent) as tmp:
        root = Path(tmp).resolve()
        helper, other, main = (root / name for name in ("helper.qq", "other.qq", "main.qq"))
        helper.write_text("old() uint: 1\n", encoding="utf-8")
        other.write_text("import helper\nf() uint: helper.old()\n", encoding="utf-8")
        main.write_text("import helper\nmain(): _=helper.old()\n", encoding="utf-8")
        env = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_CACHE=str(cache))
        params = {"capabilities": RENAME_CAPABILITIES,
                  "workspaceFolders": [{"uri": root.as_uri(), "name": "refs-workspace"}]}
        with stdio_process([str(qq), "lsp"], cwd=root, env=env,
                           expected_stderr=expected_stderr) as proc:
            c = Client(proc)
            assert c.call("initialize", params)["capabilities"]["referencesProvider"]
            c.send("initialized", {})
            uri = helper.as_uri()
            assert not c.edit("Open", helper.read_text(encoding="utf-8"), 1, uri)
            refs = c.call("textDocument/references", {
                "textDocument": {"uri": uri},
                "position": {"line": 0, "character": 0},
                "context": {"includeDeclaration": False},
            })
            got = {(item["uri"], item["range"]["start"]["line"],
                    item["range"]["start"]["character"], item["range"]["end"]["character"])
                   for item in refs}
            assert got == {(main.as_uri(), 1, 17, 20), (other.as_uri(), 1, 17, 20)}, refs
            assert c.call("shutdown", None) is None
            c.send("exit", None)


def _check_rename_workspaces(qq, cache, expected_stderr=b""):
    def checked(root, entry):
        env = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_CACHE=str(cache))
        result = subprocess.run([str(qq), "check", entry], cwd=root, env=env,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        assert result.returncode == 0 and result.stderr == expected_stderr, result.stderr

    # Closed workspace references across workspaceFolders, rootUri, and fallback discovery.
    files = {
        "helper.qq": "old() uint:1\n",
        "other.qq": 'import helper\nf() uint { _="🦘é"; helper.old() }\n',
        "main.qq": "main():_=0\n",
    }
    for mode in ("folders", "uri", "fallback"):
        with _rename_workspace(qq, cache, files, mode, expected_stderr) as (root, c):
            helper, other = ((root / name).as_uri() for name in ("helper.qq", "other.qq"))
            assert not c.edit("Open", files["helper.qq"], v=17, uri=helper)
            reply = _rename(c, files["helper.qq"], "old", "renamed", uri=helper)
            originals = {helper: files["helper.qq"], other: files["other.qq"]}
            changed = _apply_rename_plan(reply, originals, {helper: 17, other: None})
            assert changed == {uri: text.replace("old", "renamed") for uri, text in originals.items()}

    # Signed 32-bit version extremes and stale didChange rejection.
    crlf_files = {
        "helper.qq": "old() uint:1\r\n",
        "other.qq": 'import helper\r\nf() uint { _="🦘é"; helper.old() }\r\n',
        "main.qq": "main():_=0\r\n",
    }
    with _rename_workspace(qq, cache, crlf_files, expected_stderr=expected_stderr) as (root, c):
        helper, other = ((root / name).as_uri() for name in ("helper.qq", "other.qq"))
        assert not c.edit("Open", crlf_files["helper.qq"], v=-2147483648, uri=helper)
        assert not c.edit("Open", crlf_files["other.qq"], v=2147483647, uri=other)
        c.send("textDocument/didChange", {
            "textDocument": {"uri": other, "version": 2147483646},
            "contentChanges": [{"text": "broken"}],
        })
        reply = _rename(c, crlf_files["helper.qq"], "old", "renamed", uri=helper)
        originals = {helper: crlf_files["helper.qq"], other: crlf_files["other.qq"]}
        changed = _apply_rename_plan(reply, originals, {helper: -2147483648, other: 2147483647})
        assert changed == {uri: text.replace("old", "renamed") for uri, text in originals.items()}

    # Workspace rejections: structural interface in generic peer and unparseable peer.
    for extra, needle in (
        ({"helper.qq": "struct S: n uint\nS.old() uint:n\n",
          "other.qq": "import helper\niface I:old() uint\nf<T>(x T) uint:\n i I=&x\n i.old()\n"},
         "old() uint"),
        ({"helper.qq": "old() uint:1\n",
          "other.qq": "import helper\nf() uint:helper.old()\nbad(\n"}, "old"),
    ):
        case_files = {**extra, "main.qq": "main():_=0\n"}
        with _rename_workspace(qq, cache, case_files, expected_stderr=expected_stderr) as (root, c):
            helper = (root / "helper.qq").as_uri()
            assert not c.edit("Open", case_files["helper.qq"], v=5, uri=helper)
            reply = _rename(c, case_files["helper.qq"], needle, "renamed", uri=helper)
            assert reply.get("error", {}).get("code") == -32803, reply

    # Large unrelated file count in workspace.
    many = {"helper.qq": "old() uint:1\n", "main.qq": "main():_=0\n"}
    many.update({f"unrelated_{i}.qq": f"f{i}() uint:{i}\n" for i in range(260)})
    with _rename_workspace(qq, cache, many, expected_stderr=expected_stderr) as (root, c):
        helper = (root / "helper.qq").as_uri()
        assert not c.edit("Open", many["helper.qq"], v=7, uri=helper)
        reply = _rename(c, many["helper.qq"], "old", "renamed", uri=helper)
        changed = _apply_rename_plan(reply, {helper: many["helper.qq"]}, {helper: 7})
        assert changed[helper] == many["helper.qq"].replace("old", "renamed")

    # Structural interface roots across separate modules.
    structural = {
        "model.qq": "struct S:n uint\nS.old() uint:n\n",
        "protocol.qq": "iface I:old() uint\ncall_it(i I) uint:i.old()\n",
        "other.qq": "import model\nimport protocol as contract\nf() uint:\n s=model.S{1}\n contract.call_it(&s)\n",
        "main.qq": "main():_=0\n",
    }
    with _rename_workspace(qq, cache, structural, expected_stderr=expected_stderr) as (root, c):
        checked(root, "other.qq")
        model = (root / "model.qq").as_uri()
        assert not c.edit("Open", structural["model.qq"], v=5, uri=model)
        reply = _rename(c, structural["model.qq"], "old", "renamed", uri=model)
        assert reply.get("error", {}).get("code") == -32803, reply

    # Generic member/variant roots across peer modules.
    for kind, mention in (("field", False), ("field", True), ("pattern", False), ("value", False)):
        arg_a = "model.A{1}" if kind == "field" else "model.A.old"
        arg_b = "model.B{2}" if kind == "field" else "model.B.new"
        call_a, call_b = (f"helper.get({arg})" for arg in (arg_a, arg_b))
        helpers = {"field": "get<T>(v T) uint:v.old\n",
                   "pattern": "get<T>(v T) uint:match v { .old:1,_:0 }\n",
                   "value": "get<T>() T:.old\n"}
        if kind == "value":
            call_a, call_b = "helper.get<model.A>()", "helper.get<model.B>()"
        body = f'{{ _="old"; {call_b} }}' if mention else f":{call_b}"
        returns = "model.B" if kind == "value" else "uint"
        generic = {
            "helper.qq": helpers[kind],
            "model.qq": "struct A: old uint\nstruct B: old uint\n" if kind == "field" else "enum A: old,new\nenum B: old,new\n",
            "main.qq": f"import helper\nimport model\nmain():_={call_a}\n",
            "other.qq": f"import helper\nimport model\nother() {returns}{body}\n",
        }
        with _rename_workspace(qq, cache, generic, expected_stderr=expected_stderr) as (root, c):
            checked(root, "other.qq")
            for name, version in (("main.qq", 7), ("model.qq", 11)):
                assert not c.edit("Open", generic[name], v=version, uri=(root / name).as_uri())
            reply = _rename(c, generic["model.qq"], "old", "item", uri=(root / "model.qq").as_uri())
            assert reply.get("error", {}).get("code") == -32803, reply


def check_lsp_rename(qq, cwd, expected_stderr=b""):
    with _rename_client(qq, cwd / "cache", expected_stderr=expected_stderr) as c:
        _check_rename_local(c)
        _check_rename_rejections(c)
        _check_rename_imports(c, cwd)
    with _rename_client(qq, cwd / "cache", {}, expected_stderr) as c:
        source = "f(x uint) uint: x\n"
        assert not c.edit("Open", source, v=1, uri=VIRTUAL_RENAME)
        answer = _rename(c, source, "x uint", "name")
        assert answer.get("error", {}).get("code") == -32601, answer
    _check_rename_workspaces(qq, cwd / "workspaces", expected_stderr)
    _check_path_dependency_rename(qq, cwd / "path-dep-cache", expected_stderr)
    _check_closed_workspace_references(qq, cwd / "references-workspace-cache", expected_stderr)
    print("LSP semantic rename checks passed", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--bench", action="store_true")
    parser.add_argument("--resources", action="store_true", help="also count outstanding CLI allocations on LSP rename")
    parser.add_argument("-n", type=int, default=15)
    args = parser.parse_args()
    if args.n < 1:
        parser.error("choose at least one request")
    qq = args.qq.resolve()
    name, version = subprocess.check_output([qq, "--version"], text=True, timeout=10).strip().split(" ", 1)
    assert name == "qq", name
    for manifest in ("Cargo.toml", "selfhost/qq.toml"):
        assert f'version = "{version}"' in (ROOT / manifest).read_text().splitlines(), manifest
    literal = {"codeActionKind": {"valueSet": ["quickfix"]}}
    actions = {"textDocument": {"codeAction": {"codeActionLiteralSupport": literal}}}
    changes = {"workspace": {"workspaceEdit": {"documentChanges": True}}}
    run(qq, version, actions)
    symbols = {"hierarchicalDocumentSymbolSupport": True, "symbolKind": {"valueSet": list(range(1, 27))}}
    run(qq, version, {**changes, "textDocument": {"publishDiagnostics": {"relatedInformation": True},
                                                "documentSymbol": symbols}})
    run(qq, version, {**actions, **changes}, quickfix=True)
    run(qq, version, n=args.n if args.bench else 0)
    with tempfile.TemporaryDirectory(prefix="qq-refactor-") as temp:
        root = Path(temp).resolve()
        rename_qq, expected_stderr = qq, b""
        if args.resources:
            if __package__:
                from .cli_resources import build
            else:
                from cli_resources import build
            res_dir = root / "res"
            res_dir.mkdir()
            rename_qq = build(qq, res_dir, dict(os.environ, QQ_STD=str(ROOT / "std")))
            expected_stderr = b"\nlive=0\n"
        rename_dir = root / "rename"
        rename_dir.mkdir()
        check_lsp_rename(rename_qq, rename_dir, expected_stderr)
        check_extraction(qq, root)
        check_rename_and_rollback(qq, root)
    print("CLI semantic refactoring checks passed")
