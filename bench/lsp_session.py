#!/usr/bin/env python3
"""Exercise qq lsp over framed stdio. Add --bench for median request latency."""
import argparse
import json
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time

if __package__:
    from .lsp_harness import (
        Client, RENAME_CAPABILITIES, ROOT, URI, VIRTUAL_RENAME, _apply_rename_plan, _rename,
        _rename_client, _rename_offset, _rename_position, _rename_workspace, check, check_bindings,
        check_signatures, check_symbols, span, stdio_process, units,
    )
    from .lsp_refactor_cases import check_extraction, check_lsp_rename, check_rename_and_rollback
    from .lsp_workspace_cases import check_analysis_limits, check_function_analysis, check_imports
else:
    from lsp_harness import (
        Client, RENAME_CAPABILITIES, ROOT, URI, VIRTUAL_RENAME, _apply_rename_plan, _rename,
        _rename_client, _rename_offset, _rename_position, _rename_workspace, check, check_bindings,
        check_signatures, check_symbols, span, stdio_process, units,
    )
    from lsp_refactor_cases import check_extraction, check_lsp_rename, check_rename_and_rollback
    from lsp_workspace_cases import check_analysis_limits, check_function_analysis, check_imports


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
    # Two matching loops leave the compiler without a unique origin.
    ambiguous = "run(s []*uint):\n for p in s:\n  for q in s:\n   _=q\n   s[0]=p\n"
    diag, = c.edit("Change", ambiguous, 3)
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
