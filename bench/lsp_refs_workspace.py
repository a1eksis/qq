#!/usr/bin/env python3
"""Exercise workspace discovery through real LSP requests with closed and unsaved callers."""
import argparse
import re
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


def check_uninstantiated_enum_refs(qq, cache):
    # Neither generic has a caller to supply type information.
    files = {
        "lib.qq": "enum Tag: One,Two\n",
        "mid.qq": "import lib\nwrap<T>(x T) lib.Tag: lib.Tag.One\n",
        "other.qq": "import lib.*\nwrap<T>(x T) uint: match Tag.One { Tag.One:1, Tag.Two:2 }\n",
    }
    with _rename_workspace(qq, cache, files) as (root, client):
        lib = (root / "lib.qq").as_uri()
        assert not client.edit("Open", files["lib.qq"], 1, lib)
        for symbol in ("Tag", "One", "Two"):
            expected = [
                {"uri": (root / name).as_uri(), "range": span(1, m.start(), m.end())}
                for name in ("mid.qq", "other.qq")
                for m in re.finditer(rf"\b{symbol}\b", files[name].splitlines()[1])
            ]
            refs = references(client, lib, 0, files["lib.qq"].index(symbol))
            assert sorted(refs, key=lambda r: (r["uri"], r["range"]["start"]["character"])) == expected, (symbol, refs)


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


def check_closed_generic_references(qq, cache):
    # A closed root can instantiate a generic template that carries references
    # without spelling the referenced declaration in the root source.
    for root_name in ("app.qq", "zapp.qq"):
        files = {
            "lib.qq": "const MAGIC uint=7\nenum Tag: One\nhelper() uint: 1\n",
            "mid.qq": "import lib\nwrap<T>(x T) uint:\n _=lib.MAGIC\n _=lib.Tag.One\n lib.helper()\n",
            root_name: "import mid\nmain() uint: mid.wrap(41)\n",
        }
        with _rename_workspace(qq, cache, files) as (root, client):
            lib = (root / "lib.qq").as_uri()
            assert not client.edit("Open", files["lib.qq"], 1, lib)
            cases = ((0, 6, span(2, 7, 12)), (1, 5, span(3, 7, 10)), (2, 0, span(4, 5, 11)))
            for line, col, expected_range in cases:
                found = references(client, lib, line, col)
                assert found == [{
                    "uri": (root / "mid.qq").as_uri(),
                    "range": expected_range,
                }], (root_name, line, col, found)
            sources = {lib: files["lib.qq"], (root / "mid.qq").as_uri(): files["mid.qq"]}
            plan = _rename(client, files["lib.qq"], "helper", "assist", uri=lib)
            assert not plan.get("error"), (root_name, plan)
            changed = _apply_rename_plan(plan, sources, {lib: 1, (root / "mid.qq").as_uri(): None})
            assert "assist() uint" in changed[lib]
            assert "lib.assist()" in changed[(root / "mid.qq").as_uri()]


def check_generic_member_ambiguity(qq, cache):
    files = {
        "lib.qq": "struct A: n uint\nA.value() uint: n\nstruct B: n uint\nB.value() uint: n+1\n",
        "mid.qq": "import lib\nwrap<T>(x T) uint: x.value()\n",
        "clean.qq": "import lib\nfixed<T>(x T) uint: lib.A{1}.value()\n",
        "app.qq": "import mid\nimport clean\nimport lib\nmain() uint: mid.wrap(lib.A{1}) + clean.fixed(1)\n",
        "zapp.qq": "import mid\nimport lib\nmain() uint: mid.wrap(lib.B{1})\n",
    }
    with _rename_workspace(qq, cache, files) as (root, client):
        lib = (root / "lib.qq").as_uri()
        clean = (root / "clean.qq").as_uri()
        assert not client.edit("Open", files["lib.qq"], 1, lib)
        clean_col = files["clean.qq"].splitlines()[1].index("value")
        assert references(client, lib, 1, 2) == [
            {"uri": clean, "range": span(1, clean_col, clean_col + len("value"))}
        ]
        assert references(client, lib, 3, 2) == []
        plan = _rename(client, files["lib.qq"], "value() uint", "read", uri=lib)
        assert plan.get("error", {}).get("code") == -32803, plan


def check_generic_member_single_target(qq, cache):
    member_line = "wrap<T>(x T) uint: x.value()"
    files = {
        "lib.qq": "struct A: n uint\nA.value() uint: n\n",
        "mid.qq": f"import lib\n{member_line}\n",
        "app.qq": "import mid\nimport lib\nmain() uint: mid.wrap(lib.A{1})\n",
    }
    with _rename_workspace(qq, cache, files) as (root, client):
        lib = (root / "lib.qq").as_uri()
        mid = (root / "mid.qq").as_uri()
        assert not client.edit("Open", files["lib.qq"], 7, lib)
        pos = member_line.index("value")
        refs = references(client, lib, 1, 2)
        assert refs == [{"uri": mid, "range": span(1, pos, pos + len("value"))}], refs


def check_uninstantiated_generic_refs(qq, cache):
    files = {
        "lib.qq": "helper() uint: 1\npick(qty uint) uint: qty\n",
        "mid.qq": "import lib\nwrap<T>(x T) uint:\n _=lib.helper()\n lib.pick(qty=1)\n",
    }
    with _rename_workspace(qq, cache, files) as (root, client):
        lib = (root / "lib.qq").as_uri()
        mid = (root / "mid.qq").as_uri()
        assert not client.edit("Open", files["lib.qq"], 1, lib)
        assert references(client, lib, 0, 1) == [{"uri": mid, "range": span(2, 7, 13)}]
        assert references(client, lib, 1, 6) == [
            {"uri": lib, "range": span(1, 21, 24)},
            {"uri": mid, "range": span(3, 10, 13)},
        ]
        plan = _rename(client, files["lib.qq"], "helper() uint", "assist", uri=lib)
        assert not plan.get("error"), plan
        changed = _apply_rename_plan(plan, {lib: files["lib.qq"], mid: files["mid.qq"]}, {lib: 1, mid: None})
        assert "lib.assist()" in changed[mid]
        plan = _rename(client, files["lib.qq"], "qty", "amount", uri=lib)
        assert plan.get("error", {}).get("code") == -32803, plan


def check_generic_pattern_collision(qq, cache):
    # A later caller can supply the enum. Its variant takes priority over the constant.
    for tag in ("OLD", "FRESH"):
        files = {
            "lib.qq": "const OLD=1\n",
            "mid.qq": f"import lib.*\nenum E: {tag}, Next\nf<T>(v E) uint: match v {{ OLD:1,_:2 }}\n",
        }
        with _rename_workspace(qq, cache, files) as (root, client):
            lib = (root / "lib.qq").as_uri()
            assert not client.edit("Open", files["lib.qq"], 1, lib)
            plan = _rename(client, files["lib.qq"], "OLD=", "FRESH", uri=lib)
            assert plan.get("error", {}).get("code") == -32803, plan


def check_uninstantiated_generic_const_pattern(qq, cache):
    files = {
        "lib.qq": "const MAGIC uint=7\n",
        "mid.qq": "import lib\nwrap<T>(x T) uint: match x { lib.MAGIC:1, _:0 }\n",
        "app.qq": "import mid\nmain() uint: mid.wrap(7)\n",
    }
    with _rename_workspace(qq, cache, files) as (root, client):
        lib = (root / "lib.qq").as_uri()
        mid = (root / "mid.qq").as_uri()
        assert not client.edit("Open", files["lib.qq"], 1, lib)
        refs = references(client, lib, 0, 6)
        start = files["mid.qq"].splitlines()[1].index("MAGIC")
        assert refs == [{"uri": mid, "range": span(1, start, start + 5)}], refs


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-workspace-") as temp:
        cache = Path(temp) / "cache"
        check_uninstantiated_enum_refs(args.qq.resolve(), cache)
        check_references(args.qq.resolve(), cache)
        check_rename(args.qq.resolve(), cache)
        check_indirect_rename(args.qq.resolve(), cache)
        check_closed_generic_references(args.qq.resolve(), cache)
        check_generic_member_ambiguity(args.qq.resolve(), cache)
        check_generic_member_single_target(args.qq.resolve(), cache)
        check_uninstantiated_generic_refs(args.qq.resolve(), cache)
        check_uninstantiated_generic_const_pattern(args.qq.resolve(), cache)
        check_generic_pattern_collision(args.qq.resolve(), cache)
    print("LSP workspace references and rename checks passed")
