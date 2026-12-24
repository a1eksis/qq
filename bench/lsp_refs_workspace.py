#!/usr/bin/env python3
"""Exercise workspace discovery through real LSP requests with closed and unsaved callers."""
import argparse
import tempfile
from pathlib import Path

if __package__:
    from .lsp_session import ROOT, _apply_rename_plan, _rename, _rename_workspace, span
else:
    from lsp_session import ROOT, _apply_rename_plan, _rename, _rename_workspace, span


def references(client, uri, line=0, column=0):
    return client.call("textDocument/references", {
        "textDocument": {"uri": uri},
        "position": {"line": line, "character": column},
        "context": {"includeDeclaration": False},
    })


def check_references(qq, cache):
    helper = "lookup() uint: 2\n"
    caller = "import helper\nf() uint: helper.lookup()\n"
    other = "f() uint: 1\n"
    files = {"app/helper.qq": helper, "app/closed.qq": caller, "app/opened.qq": other, "app/stale.qq": caller}
    # A generated tree must not use up the discovery budget before reaching real callers.
    oversize = " " * (1024 * 1024 + 1)
    for folder in (".git", "target", ".local", ".ruff_cache", "node_modules"):
        files[f"{folder}/generated.qq"] = oversize
    with _rename_workspace(qq, cache, files) as (root, client):
        h, opened, stale, closed = ((root / "app" / f"{n}.qq").as_uri() for n in ("helper", "opened", "stale", "closed"))
        assert not client.edit("Open", helper, 1, h)
        assert not client.edit("Open", caller, 2, opened)
        assert not client.edit("Open", other, 3, stale)
        refs = references(client, h)
        assert sorted(refs, key=lambda x: x["uri"]) == [
            {"uri": uri, "range": span(1, 17, 23)} for uri in (closed, opened)
        ], refs

    # Discard partial discovery when an ordinary source exceeds the limit.
    files = {"helper.qq": helper, "closed.qq": caller}
    with _rename_workspace(qq, cache, files) as (root, client):
        h = (root / "helper.qq").as_uri()
        assert not client.edit("Open", helper, 1, h)
        (root / "too_big.qq").write_text(oversize)
        reply = client.request_raw("textDocument/references", {
            "textDocument": {"uri": h}, "position": {"line": 0, "character": 0},
            "context": {"includeDeclaration": False},
        })
        assert reply["error"]["code"] == -32803 and "limit" in reply["error"]["message"], reply
        (root / "too_big.qq").unlink()
        assert [ref["uri"] for ref in references(client, h)] == [(root / "closed.qq").as_uri()]


def check_rename(qq, cache):
    helper = "lookup(qty uint) uint: qty+1\n"
    caller = "import helper\nf() uint: helper.lookup(qty=2)\n"
    files = {"helper.qq": helper, "closed.qq": caller, "main.qq": "other(qty uint) uint: qty\nbad(\n"}
    with _rename_workspace(qq, cache, files) as (root, client):
        h, c = ((root / name).as_uri() for name in ("helper.qq", "closed.qq"))
        assert not client.edit("Open", helper, 7, h)
        plan = _rename(client, helper, "qty", "amount", uri=h)
        sources = {h: helper, c: caller}
        changed = _apply_rename_plan(plan, sources, {h: 7, c: None})
        assert changed == {uri: text.replace("qty", "amount") for uri, text in sources.items()}
    files["closed.qq"] += "bad(\n"
    with _rename_workspace(qq, cache, files) as (root, client):
        h = (root / "helper.qq").as_uri()
        assert not client.edit("Open", helper, 7, h)
        plan = _rename(client, helper, "qty", "amount", uri=h)
        assert plan.get("error", {}).get("code") == -32803, plan

    # A private function cannot expose its parameter labels to a caller.
    private = "_" + helper
    files = {"helper.qq": private, "main.qq": "bad(qty=2\n"}
    with _rename_workspace(qq, cache, files) as (root, client):
        h = (root / "helper.qq").as_uri()
        assert not client.edit("Open", private, 7, h)
        plan = _rename(client, private, "qty", "amount", uri=h)
        assert _apply_rename_plan(plan, {h: private}, {h: 7}) == {h: private.replace("qty", "amount")}


def check_indirect_rename(qq, cache):
    # The driver instantiates the call without spelling the parameter name.
    files = {
        "model.qq": "struct S: n uint\nS.run(qty uint) uint: n+qty\n",
        "other.qq": "get<T>(v T) uint: v.run(qty=1)\n",
        "driver.qq": "import model\nimport other\nf() uint: other.get(model.S{1})\n",
    }
    with _rename_workspace(qq, cache, files) as (root, client):
        h = (root / "model.qq").as_uri()
        assert not client.edit("Open", files["model.qq"], 7, h)
        refs = references(client, h, 1, 6)
        assert sorted(refs, key=lambda x: x["uri"]) == [
            {"uri": h, "range": span(1, 24, 27)},
            {"uri": (root / "other.qq").as_uri(), "range": span(0, 24, 27)},
        ], refs
        plan = _rename(client, files["model.qq"], "qty", "amount", uri=h)
        assert plan.get("error", {}).get("code") == -32803, plan


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-workspace-") as temp:
        cache = Path(temp) / "cache"
        check_references(args.qq.resolve(), cache)
        check_rename(args.qq.resolve(), cache)
        check_indirect_rename(args.qq.resolve(), cache)
    print("LSP workspace references and rename checks passed")
