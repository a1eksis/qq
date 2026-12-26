#!/usr/bin/env python3
"""Exercise incremental editing and semantic editor queries over framed JSON-RPC."""
import argparse
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path

if __package__:
    from .lsp_session import Client, ROOT, span, stdio_process, units
else:
    from lsp_session import Client, ROOT, span, stdio_process, units


@contextmanager
def server(qq, root, **params):
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_CACHE=str(root / "cache"))
    with stdio_process([qq, "lsp"], cwd=root, env=settings) as proc:
        c = Client(proc)
        caps = c.call("initialize", params)["capabilities"]
        sync = caps["textDocumentSync"]
        assert sync == {"openClose": True, "change": 2} and caps["positionEncoding"] == "utf-16", caps
        c.capabilities = caps
        c.send("initialized", {})
        yield c
        assert c.call("shutdown", None) is None
        c.send("exit", None)


def change(c, uri, version, *changes, expect=True):
    doc = {"uri": uri, "version": version}
    c.send("textDocument/didChange", {"textDocument": doc, "contentChanges": changes}, escaped=True)
    if expect:
        return c.receive(uri, version)["params"]["diagnostics"]


def replace(row, lo, hi, text):
    return {"range": span(row, lo, hi), "text": text}


def check_edits(c, root):
    uri = (root / "edits.qq").as_uri()
    line = 'main() { _="🦘é"; _=get() }'
    src = "get() uint: 1\r\n" + line + "\r\n"
    assert not c.edit("Open", src, 1, uri)
    # New coordinates are relative to the result of every preceding event.
    at = units(line[:line.index("🦘")])
    call = units(line[:line.index("get")]) - 2
    diag, = change(c, uri, 2, {**replace(1, at, at + 3, "x"), "rangeLength": 3},
                   replace(0, 0, 0, "// 🦘\n"), replace(2, call, call + 3, "unknown"))
    assert diag["code"] == "E108" and diag["range"] == span(2, call, call + 7), diag
    assert not change(c, uri, 3, replace(2, call, call + 7, "get"),
                      {"range": {"start": {"line": 0, "character": 0},
                                 "end": {"line": 1, "character": 0}},
                       "rangeLength": 6, "text": ""})
    assert c.definition(1, call, uri) == {"uri": uri, "range": span(0, 0, 3)}
    # A rejected batch must leave both the text and version untouched.
    change(c, uri, 3, replace(0, 0, 3, "stale"), expect=False)
    for bad in (replace(0, 2, 1, ""), replace(0, 100, 100, ""), replace(4, 0, 0, ""),
                replace(0, -1, 2, ""), replace(0, 0, 1.5, ""), replace(2**31, 0, 0, ""),
                {**replace(0, 0, 1, ""), "rangeLength": 0}, {"text": "", "range": None},
                {"text": "partial", "rangeLength": 2}, {"text": 123}, {}, {**replace(0, 1, 2, "x"), "range": {"start": {}}}):
        change(c, uri, 4, replace(0, 0, 3, "oops"), bad, expect=False)
    change(c, uri, 4, {"text": src}, replace(1, at + 1, at + 2, "x"), expect=False)
    assert "get() uint" in c.hover(1, call, uri)
    c.check_errors(uri, 3)
    assert not change(c, uri, 4, {"text": src}, replace(2, 0, 0, "last() uint: 3\r"))
    assert "last() uint" in c.hover(2, 0, uri)
    # Keep lone CR boundaries exact across notifications and CRLF joins.
    assert not change(c, uri, 5, replace(3, 0, 0, "\nadded() bool: true\n"))
    assert "added() bool" in c.hover(3, 0, uri)
    assert not change(c, uri, 6, replace(0, 0, 0, "// a\r"), replace(1, 0, 0, "\n"))
    assert "get() uint" in c.hover(1, 0, uri)
    # Deleting between CR and LF joins them before the next ranged edit.
    cr_uri = (root / "cr_join.qq").as_uri()
    cr_src = "a() uint: 1\rx\nb() uint: 2\n"
    c.edit("Open", cr_src, 7, cr_uri)
    cr_diags = change(c, cr_uri, 8, replace(1, 0, 1, ""), replace(1, 0, 0, "c"))
    assert not cr_diags, cr_diags
    assert "cb() uint" in c.hover(1, 0, cr_uri)
    assert not c.edit("Close", uri=cr_uri)
    assert not c.edit("Close", uri=uri)


def check_diagnostic_origins(qq, root):
    def note(diags, uri, line, start, token, reason, code="E105"):
        diag, = diags
        assert diag["code"] == code and diag.get("relatedInformation") == [{
            "location": {"uri": uri, "range": span(line, start, start + len(token))},
            "message": reason,
        }], diag

    root = root / "source notes"
    root.mkdir()
    uri = (root / "main.qq").as_uri()
    helper = root / "helper.qq"
    peer_uri = helper.as_uri()
    peer_overlay_uri = peer_uri.replace("file://", "file://localhost", 1)
    peer = 'import std/io\r\nemit<T>(v T):\r\n _=v\r\n _="🙂"; io.println("hi")\r\n'
    helper.write_bytes(peer.encode("utf-8"))
    local_prefix = ' _="é🔥"; '
    local = f"run():\r\n{local_prefix}print_u(1)\r\n"
    capabilities = {"textDocument": {"publishDiagnostics": {"relatedInformation": True}}}
    with server(qq, root, capabilities=capabilities) as c:
        diagnostics = c.edit("Open", local, 1, uri)
        note(diagnostics, uri, 1, units(local_prefix), "print_u", "calling builtin 'print_u' requires io")
        assert c.edit("Save", v=1, uri=uri) == diagnostics
        protected = f"import std/vec\nrun(v *vec.Vec<uint>):\n{local_prefix}v.len=100\n"
        note(c.edit("Change", protected, 2, uri), uri, 2, units(local_prefix), "v",
             "protected length access requires mem")
        escaping = f"run() *uint:\n{local_prefix}local=1\n &local\n"
        note(c.edit("Change", escaping, 3, uri), uri, 1, units(local_prefix), "local",
             "local 'local' declared here", code="E122")
        src = "import helper\n\nrun(): helper.emit(1)\n"
        reason = "calling 'io.println' requires io (via run -> emit)"
        note(c.edit("Change", src, 4, uri), peer_uri, 3, units(' _="🙂"; '), "io", reason)
        assert not c.edit("Open", peer, 1, peer_overlay_uri)
        note(c.receive(uri, 4)["params"]["diagnostics"], peer_overlay_uri, 3, units(' _="🙂"; '), "io", reason)
        changed = peer.replace(' _="🙂";', ' // moved\r\n _="abcd";')
        assert not c.edit("Change", changed, 2, peer_overlay_uri)
        note(c.receive(uri, 4)["params"]["diagnostics"], peer_overlay_uri, 4, units(' _="abcd"; '), "io", reason)
        assert not c.edit("Close", uri=peer_overlay_uri)
        note(c.receive(uri, 4)["params"]["diagnostics"], peer_uri, 3, units(' _="🙂"; '), "io", reason)
        assert not c.edit("Close", uri=uri)
    plain = {key: value for key, value in diagnostics[0].items() if key != "relatedInformation"}
    disabled = {"textDocument": {"publishDiagnostics": {"relatedInformation": False}}}
    for advertised in ({}, disabled):
        with server(qq, root, capabilities=advertised) as c:
            assert c.edit("Open", local, 1, uri) == [plain]
            assert not c.edit("Close", uri=uri)


def check_hints_symbols(qq, root):
    (root / "helper.qq").write_text("import std/str\nlookup() uint: 2\n_alloc() str.Buf: str.buf_with_cap(16)\n")
    (root / "closed.qq").write_text("lookup_more() uint: 3\n")
    uri = (root / "helper.qq").as_uri()
    main_uri = (root / "main.qq").as_uri()
    init = {"workspaceFolders": [{"uri": root.as_uri(), "name": "workspace"}]}
    with server(qq, root, **init) as c:
        assert not c.edit("Open", (root / "helper.qq").read_text(), 1, uri)
        unicode_line = ' _="🦘é"; unicode_value=3'
        main = f"main():\n count=42\n _=count\n{unicode_line}\n _=unicode_value\n"
        assert not c.edit("Open", main, 2, main_uri)
        hints = c.call("textDocument/inlayHint", {
            "textDocument": {"uri": main_uri}, "range": {"start": {"line": 0, "character": 0}, "end": {"line": 4, "character": 0}},
        })
        assert any(h["label"] == ": uint" and h["position"] == {"line": 1, "character": 6}
                   for h in hints), hints
        unicode_at = units(unicode_line[:unicode_line.index("unicode_value")]) + len("unicode_value")
        assert any(h["label"] == ": uint" and h["position"] == {"line": 3, "character": unicode_at}
                   for h in hints), hints
        nested = ("enum Choice:\n value(uint)\n empty\n"
                  "selected() Choice: Choice.value(3)\n"
                  "main():\n if true:\n  nested=1\n  _=nested\n"
                  " for i..2:\n  item=3\n  _=item\n"
                  " maybe ?uint=1\n if bound=maybe:\n  inside=bound\n  _=inside\n"
                  " match selected():\n  value(item):\n   matched=item\n   _=matched\n  .empty: 0\n")
        nested_uri = (root / "nested.qq").as_uri()
        assert not c.edit("Open", nested, 3, nested_uri)
        nested_hints = c.call("textDocument/inlayHint", {
            "textDocument": {"uri": nested_uri},
            "range": {"start": {"line": 0, "character": 0}, "end": {"line": 20, "character": 0}},
        })
        assert {h["label"] for h in nested_hints} >= {": uint"}, nested_hints
        assert {
            (h["position"]["line"], h["position"]["character"], h["label"])
            for h in nested_hints
        } >= {
            (6, 8, ": uint"), (8, 6, ": uint"), (9, 6, ": uint"),
            (12, 9, ": uint"), (13, 8, ": uint"), (16, 12, ": uint"),
            (17, 10, ": uint"),
        }, nested_hints
        assert not c.edit("Close", uri=nested_uri)
        effects = c.call("textDocument/inlayHint", {
            "textDocument": {"uri": uri}, "range": {"start": {"line": 0, "character": 0}, "end": {"line": 3, "character": 0}},
        })
        assert any(h["label"] == "uses alloc" and h["position"]["line"] == 2 for h in effects), effects
        symbols = c.call("workspace/symbol", {"query": "look"})
        assert {s["name"] for s in symbols} == {"lookup", "lookup_more"}, symbols
        assert {s["location"]["uri"] for s in symbols} == {uri, (root / "closed.qq").as_uri()}, symbols
        oversized = root / "oversized.qq"
        oversized.write_text("//" + "x" * (1024 * 1024), encoding="utf-8")
        limited = c.request_raw("workspace/symbol", {"query": "look"})
        assert limited.get("error", {}).get("code") == -32803, limited
        assert "limit" in limited["error"]["message"], limited
        oversized.unlink()
        symbols = c.call("workspace/symbol", {"query": "look"})
        assert {s["name"] for s in symbols} == {"lookup", "lookup_more"}, symbols
        unsaved_path = root / "new_unsaved.qq"
        unsaved_uri = unsaved_path.as_uri()
        assert not unsaved_path.exists()
        assert not c.edit("Open", "fresh_symbol() uint: 7\n", 4, unsaved_uri)
        unsaved_symbols = c.call("workspace/symbol", {"query": "fresh_symbol"})
        assert [s["name"] for s in unsaved_symbols] == ["fresh_symbol"], unsaved_symbols
        assert unsaved_symbols[0]["location"]["uri"] == unsaved_uri
        assert not c.edit("Close", uri=unsaved_uri)
        coverage_uri = (root / "coverage.qq").as_uri()
        coverage = (
            "_bool(n uint) bool!bad:\n if n==0: fail bad\n true\n"
            "_fail_value() uint!bad:\n fail bad\n 0\n"
            "_guard(maybe ?uint) uint!bad(uint):\n"
            " value=maybe else fail bad(_fail_value() catch _ as guard_tag: 1)\n value\n"
            "_payload() uint:\n"
            " value=_guard(none) catch { bad(payload_value): { payload_local=payload_value; payload_local } }\n"
            " value\n"
            "_probe():\n"
            " for i..2 if _bool(i) catch { _ as range_tag: range_tag.len > 0 }:\n"
            "  range_item=i\n  _=range_item\n"
            " for item in [1,2] if _bool(item) catch { _ as iter_tag: iter_tag.len > 0 }:\n"
            "  iter_item=item\n  _=iter_item\n"
            " for iter_index, indexed in [10,20]:\n"
            "  indexed_item=indexed\n  _=indexed_item\n"
            " maybe ?uint=none\n"
            " coalesced=(if true { coalesce_local=1; maybe } else { maybe }) ?? 2\n"
            " for inv_item..2 inv (if true { inv_local=1; inv_local } else { 1 })==1:\n"
            "  _=inv_item\n"
            " left,right=(1,2)\n _=left\n _=right\n _=_payload()\n"
        )
        wide_names = [f"wide{i}" for i in range(65)]
        wide_values = ",".join("1" for _ in wide_names)
        coverage += " " + ",".join(wide_names) + "=(" + wide_values + ")\n _=wide0\n _=wide64\n"
        coverage_lines = coverage.splitlines()
        assert not c.edit("Open", coverage, 4, coverage_uri)
        coverage_hints = c.call("textDocument/inlayHint", {
            "textDocument": {"uri": coverage_uri},
            "range": {"start": {"line": 0, "character": 0},
                      "end": {"line": len(coverage_lines) - 1, "character": 0}},
        })
        coverage_names = (
            ("guard_tag", ": str"), ("payload_value", ": uint"),
            ("payload_local", ": uint"), ("range_tag", ": str"),
            ("range_item", ": uint"), ("iter_tag", ": str"),
            ("iter_item", ": uint"), ("iter_index", ": uint"),
            ("indexed", ": uint"), ("indexed_item", ": uint"),
            ("coalesce_local", ": uint"), ("inv_local", ": uint"),
            ("left", ": uint"), ("right", ": uint"),
            ("wide0", ": uint"), ("wide64", ": uint"),
        )
        expected_coverage = set()
        for name, label in coverage_names:
            line = next(i for i, text in enumerate(coverage_lines) if name in text)
            expected_coverage.add((line, coverage_lines[line].index(name) + len(name), label))
        assert expected_coverage <= {
            (h["position"]["line"], h["position"]["character"], h["label"])
            for h in coverage_hints
        }, coverage_hints
        assert not c.edit("Close", uri=coverage_uri)
        assert not c.edit("Close", uri=main_uri)
        assert not c.edit("Close", uri=uri)
    with server(qq, root, **init) as c:
        symbols = c.call("workspace/symbol", {"query": "look"})
        assert {s["name"] for s in symbols} == {"lookup", "lookup_more"}, symbols
    with server(qq, root, rootUri=root.as_uri()) as c:
        symbols = c.call("workspace/symbol", {"query": "look"})
        assert {s["name"] for s in symbols} == {"lookup", "lookup_more"}, symbols
    rootless_path = root / "rootless_unsaved.qq"
    with server(qq, root) as c:
        rootless_uri = rootless_path.as_uri()
        assert not rootless_path.exists()
        assert not c.edit("Open", "rootless_symbol() uint: 9\n", 1, rootless_uri)
        rootless_symbols = c.call("workspace/symbol", {"query": "rootless_symbol"})
        assert [s["name"] for s in rootless_symbols] == ["rootless_symbol"], rootless_symbols
        assert not c.edit("Close", uri=rootless_uri)



def check_workspace_folders(qq, root):
    folders, paths = {}, {}
    for key in "abc":
        folder = root / f"folder {key}"
        folder.mkdir()
        folders[key] = {"name": folder.name, "uri": folder.as_uri()}
        paths[key] = folder / "source.qq"
        paths[key].write_text(f"folder_probe_{key}() uint: 1\n", encoding="utf-8")

    peer = paths["a"].parent / "closed.qq"
    caller = "peer() uint: source.folder_probe_a()"
    peer.write_text(f"import source\n{caller}\n", encoding="utf-8")
    col = caller.index("folder_probe_a")
    ref = {"uri": peer.as_uri(), "range": span(1, col, col + len("folder_probe_a"))}
    origin = {"textDocument": {"uri": paths["a"].as_uri()}, "position": {"line": 0, "character": 1}}

    def symbols(c, *names):
        hits = c.call("workspace/symbol", {"query": "folder_probe_"})
        assert sorted((hit["name"], hit["location"]["uri"]) for hit in hits) == sorted(
            (f"folder_probe_{name}", paths[name[0]].as_uri()) for name in names
        ), hits
        for hit in hits:
            assert hit["location"]["range"] == span(0, 0, len(hit["name"])), hit

    def update(c, *, added=(), removed=()):
        c.send("workspace/didChangeWorkspaceFolders", {
            "event": {"added": list(added), "removed": list(removed)},
        })

    def alias(key):
        folder = folders[key]
        return {**folder, "uri": folder["uri"].replace("file://", "file://localhost", 1) + "/"}

    caps = {"workspace": {"workspaceFolders": True, "workspaceEdit": {"documentChanges": True}}}
    with server(qq, root, capabilities=caps, rootUri=folders["a"]["uri"],
                workspaceFolders=[folders["a"], folders["b"]]) as c:
        symbols(c, "a", "b")
        c.send("workspace/didChangeWorkspaceFolders", {
            "event": {"added": [folders["c"]], "removed": folders["a"]},
        })
        symbols(c, "a", "b")
        update(c, added=[folders["c"], alias("c")])
        symbols(c, "a", "b", "c")
        assert not c.edit("Open", paths["a"].read_text(encoding="utf-8"), 1, paths["a"].as_uri())
        assert c.call("textDocument/references", origin) == [ref]
        uri = paths["b"].as_uri()
        overlay = "folder_probe_b_overlay() uint: 2\nbroken(): _=missing_name\n"
        diag, = c.edit("Open", overlay, 7, uri)
        assert diag["code"] == "E108", diag
        publication = c.published[uri]
        symbols(c, "a", "b_overlay", "c")
        update(c, removed=[alias("b")])
        symbols(c, "a", "c")
        update(c, removed=[folders["a"], folders["c"]])
        symbols(c)
        assert c.call("textDocument/references", origin) == []
        plan = c.call("textDocument/rename", {**origin, "newName": "replacement_a"})
        assert {change["textDocument"]["uri"]: change["textDocument"]["version"]
                for change in plan["documentChanges"]} == {
            paths["a"].as_uri(): 1, peer.as_uri(): None,
        }, plan
        assert "folder_probe_b_overlay() uint" in c.hover(0, 4, uri)
        assert c.published[uri] is publication
        update(c, added=[folders["b"]])
        symbols(c, "b_overlay")
        assert c.capabilities["workspace"]["workspaceFolders"] == {
            "supported": True, "changeNotifications": True,
        }
        assert not c.edit("Close", uri=uri)
        assert not c.edit("Close", uri=paths["a"].as_uri())

    with server(qq, root, capabilities=caps, rootUri=folders["a"]["uri"], workspaceFolders=[]) as c:
        assert not c.edit("Open", paths["b"].read_text(encoding="utf-8"), 1, paths["b"].as_uri())
        symbols(c)
        assert not c.edit("Close", uri=paths["b"].as_uri())

    with server(qq, root, capabilities=caps, workspaceFolders=None) as c:
        uri = paths["b"].as_uri()
        assert not c.edit("Open", paths["b"].read_text(encoding="utf-8"), 1, uri)
        update(c)
        update(c, removed=[folders["a"]])
        symbols(c, "b")
        assert not c.edit("Close", uri=uri)


def run(qq):
    with tempfile.TemporaryDirectory(prefix="qq-lsp-incremental-") as temp:
        root = Path(temp).resolve()
        check_diagnostic_origins(qq, root)
        with server(qq, root) as c:
            check_edits(c, root)
        with server(qq, root) as c:
            check_hints_symbols(qq, root)
        check_workspace_folders(qq, root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    run(args.qq.resolve())
    print("LSP incremental, inlay and workspace symbol checks passed")
