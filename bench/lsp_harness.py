"""Framed LSP test client, core navigation checks and rename helpers."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import subprocess
import tempfile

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
