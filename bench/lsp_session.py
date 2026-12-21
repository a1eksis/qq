#!/usr/bin/env python3
"""Exercise qq lsp over framed stdio. Add --bench for median request latency."""
import argparse
import json
import os
from pathlib import Path
import select
import statistics
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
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

    def write(self, body):
        self.proc.stdin.write(f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
        self.proc.stdin.flush()

    def send(self, method, params, req=None, escaped=False):
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        if req is not None:
            msg["id"] = req
        self.write(json.dumps(msg, ensure_ascii=escaped, separators=(",", ":")).encode())

    def receive(self):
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

    def call(self, method, params):
        self.request += 1
        self.send(method, params, self.request)
        reply = self.receive()
        assert reply.get("id") == self.request, reply
        return reply["result"]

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
        msg = self.receive()
        assert msg["method"] == "textDocument/publishDiagnostics"
        data = msg["params"]
        assert data["uri"] == uri and data.get("version") == v, data
        return data["diagnostics"]

    def hover(self, line, ch, uri=URI):
        args = {"textDocument": {"uri": uri}, "position": {"line": line, "character": ch}}
        hit = self.call("textDocument/hover", args)
        return hit["contents"]["value"] if hit else None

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
    partial["contentChanges"][0]["range"] = span(1, 0, 3)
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
    assert c.receive()["params"] == {"uri": URI, "version": 6, "diagnostics": []}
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


def check_borrow(c, related):
    head = "f(flag bool):\r\n x=1\r\n y=2\r\n p=if flag: &x else: &y\r\n if flag:\r\n"
    read = ' _="é🔥"; _=*'
    # Equal byte lengths, different UTF-16 columns. Keep the first invalidating write.
    for v, write in enumerate(('  _="🙂"; ', '  _="abcd"; '), 1):
        src = head + write + "x=3\r\n else:\r\n  y=4\r\n x=5\r\n" + read + "p\r\n"
        diag, = c.edit("Open" if v == 1 else "Change", src, v)
        assert diag["code"] == "E130" and diag["range"] == span(9, units(read), units(read) + 1), diag
        if related:
            location = {"uri": URI, "range": span(5, units(write), units(write) + 1)}
            assert diag["relatedInformation"] == [{"location": location, "message": "Borrow invalidated here"}], diag
        else:
            assert "relatedInformation" not in diag, diag
    assert not c.edit("Change", "f(): _=1", 3)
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

    other = "file:///tmp/other/qq%20editor.qq"
    shared = c.edit("Open", 'send()!busy { puts("retry"); fail closed }\n', 8, other)
    assert {d["code"] for d in shared} == {"E104", "E105"}, shared
    at = span(0, 11, 11)
    assert fixes(other, 8, shared) == [[(" uses io", at)], [("|closed", at)]]
    c.send("textDocument/didChange", {"textDocument": {"uri": URI, "version": 3},
                                      "contentChanges": [{"text": "main(): _=0"}]})
    assert fixes(URI, 4, indexed) == group
    assert not c.edit("Change", "import std/os\n" + src, 5)
    assert not fixes(URI, 5, indexed)

    for version, (code, source, typo, name) in enumerate((
        ("E115", 'struct R: label str, count uint\r\nf() R: R{label="é中🙂" coutn=3}', "coutn", "count"),
        ("E115", 'struct R: label str, count uint\r\nf() R: R{label="🙂π🙂e\u0301😀" coun=3}', "coun", "count"),
        ("E107", "enum E: Ready, Done\nf() E: .Raedy", "Raedy", "Ready"),
        ("E108", "f(total ?uint) uint {\nif value=total {\nvaleu\n} else: 1\n}", "valeu", "value"),
        ("E109", "struct R: count uint\nf(t R) uint: t.counnt", "counnt", "count"),
        ("E109", "f(arr uint[2]) uint: (arr.\nlne)", "lne", "len"),
        ("E017", 'main() { _="π🙂"; if true: { return } }\r\n', ":", ""),
        ("E017", 'main() {\r\n _="π🙂"; ready=true; x=8; if ready: { x >>= 1 } }\r\n', ":", ""),
        ("E017", 'main() {\r\n _="π🙂"; ready=true; x=8; if ready:{x >>= 1} }\r\n', ":", " "),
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


def run(qq, n, client=None, quickfix=False):
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryFile() as err:
        proc = subprocess.Popen([qq, "lsp"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
        try:
            c = Client(proc)
            init = c.call("initialize", {"capabilities": client or {}})
            version = init["serverInfo"]["version"]
            assert subprocess.check_output([qq, "--version"], text=True).strip() == f"qq {version}"
            for manifest in ("Cargo.toml", "selfhost/qq.toml"):
                assert f'version = "{version}"' in (ROOT / manifest).read_text().splitlines(), manifest
            caps = init["capabilities"]
            assert caps["textDocumentSync"] == 1 and caps.get("positionEncoding", "utf-16") == "utf-16"
            c.send("initialized", {})
            publish = (client or {}).get("textDocument", {}).get("publishDiagnostics", {})
            check_borrow(c, publish.get("relatedInformation", False))
            if quickfix:
                assert caps["codeActionProvider"]["codeActionKinds"] == ["quickfix"], caps
                check_fixes(c)
            else:
                assert not caps.get("codeActionProvider"), caps
            if client is None:
                check(c)
                print("LSP session checks passed", flush=True)
            if n:
                benchmark(c, n)
            assert c.call("shutdown", None) is None
            c.send("exit", None)
            proc.stdin.close()
            assert proc.wait(timeout=10) == 0 and not c.pending and not proc.stdout.read()
            err.seek(0)
            assert not err.read(500)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc.stdin.close()
            proc.stdout.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--bench", action="store_true")
    parser.add_argument("-n", type=int, default=15)
    args = parser.parse_args()
    if args.n < 1:
        parser.error("choose at least one request")
    qq = args.qq.resolve()
    literal = {"codeActionKind": {"valueSet": ["quickfix"]}}
    actions = {"textDocument": {"codeAction": {"codeActionLiteralSupport": literal}}}
    changes = {"workspace": {"workspaceEdit": {"documentChanges": True}}}
    run(qq, 0, actions)
    run(qq, 0, {**changes, "textDocument": {"publishDiagnostics": {"relatedInformation": True}}})
    run(qq, 0, {**actions, **changes}, quickfix=True)
    run(qq, args.n if args.bench else 0)
