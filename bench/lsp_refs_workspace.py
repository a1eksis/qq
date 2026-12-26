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


def check_prefix_budget_matrix(qq, cache):
    pairs = (
        ("lookup", "lookup_count"),
        ("fetch", "fetch_all"),
        ("entry", "entries"),
        ("value", "value_count"),
        ("measure", "measurement"),
        ("query", "query_name"),
    )
    for name, longer in pairs:
        helper = f"{name}() uint: 2\n"
        caller = f"import helper\nf() uint: helper.{name}()\n"
        files = {"helper.qq": helper, "closed.qq": caller}
        with _rename_workspace(qq, cache, files) as (root, client):
            uri = (root / "helper.qq").as_uri()
            closed = (root / "closed.qq").as_uri()
            assert not client.edit("Open", helper, 1, uri)
            for n in range(9):
                (root / f"other{n}.qq").write_text(f"{longer}() uint: 1\n//" + "x" * 950_000)
            start = caller.splitlines()[1].index(name)
            refs = references(client, uri, 0, 0)
            assert refs == [{"uri": closed, "range": span(1, start, start + len(name))}], (name, refs)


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


def stale_closed_rename(qq, cache):
    source = "import helper\nread() uint: helper.old()\n"
    original = "old() uint: 1\n\n"
    moved = "\nold() uint: 1\n"
    files = {"main.qq": source, "helper.qq": original}
    with _rename_workspace(qq, cache, files) as (root, c):
        helper = root / "helper.qq"
        uri, peer = (root / "main.qq").as_uri(), helper.as_uri()
        assert not c.edit("Open", source, v=7, uri=uri)

        def check_edit(version):
            reply = _rename(c, source, "old", "renamed", uri=uri)
            changed = _apply_rename_plan(reply, {uri: source, peer: original}, {uri: 7, peer: version})
            assert changed == {uri: source.replace("old", "renamed"),
                               peer: original.replace("old", "renamed")}, changed

        check_edit(None)
        try:
            for replacement in (moved, original + "// extra bytes\n", None):
                if replacement is None:
                    helper.unlink()
                else:
                    helper.write_bytes(replacement.encode())
                reply = _rename(c, source, "old", "renamed", uri=uri)
                error = reply.get("error", {})
                assert error.get("code") == -32803 and "a closed file changed on disk" in error["message"], reply
            helper.write_bytes(moved.encode())
            for version in (None, 11):
                assert not c.edit("Open", original, v=version, uri=peer)
                check_edit(version)
                assert not c.edit("Close", uri=peer)
        finally:
            helper.write_bytes(original.encode())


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


def check_uninstantiated_generic_receiver_field(qq, cache):
    # Generic receiver fields lack checked bindings before instantiation.
    lib = "const Count uint=1\n"
    mid = "import lib.*\nstruct Box<T>: Count uint,item T\nBox<T>.read() uint: Count\n"
    with _rename_workspace(qq, cache, {"lib.qq": lib, "mid.qq": mid}) as (root, client):
        lib_uri = (root / "lib.qq").as_uri()
        mid_uri = (root / "mid.qq").as_uri()
        assert not client.edit("Open", lib, 1, lib_uri)
        assert not client.edit("Open", mid, 1, mid_uri)
        assert references(client, lib_uri, 0, lib.index("Count")) == [], "receiver field must not reference the imported constant"
        field_col = mid.splitlines()[1].index("Count")
        method_line = mid.splitlines()[2]
        assert references(client, mid_uri, 1, field_col) == [
            {"uri": mid_uri, "range": span(2, method_line.index("Count"), method_line.index("Count") + 5)}
        ]
        plan = _rename(client, lib, "Count", "Total", uri=lib_uri)
        assert not plan.get("error"), plan
        changed = _apply_rename_plan(plan, {lib_uri: lib, mid_uri: mid}, {lib_uri: 1, mid_uri: 1})
        assert changed[lib_uri] == "const Total uint=1\n"
        assert changed[mid_uri] == mid


def check_generic_reference_matrix(qq, cache):
    helper = "helper() uint: 1\n"
    files = {"lib.qq": helper}
    for i in range(60):
        files[f"mod{i:02}.qq"] = f"import lib\nwrap{i}<T>(x T) uint:\n _=lib.helper()\n"
    with _rename_workspace(qq, cache, files) as (root, client):
        lib = (root / "lib.qq").as_uri()
        assert not client.edit("Open", helper, 1, lib)
        expected = []
        sources = {lib: helper}
        versions = {lib: 1}
        for i in range(60):
            name = f"mod{i:02}.qq"
            uri = (root / name).as_uri()
            source = files[name]
            start = source.splitlines()[2].index("helper")
            expected.append({"uri": uri, "range": span(2, start, start + 6)})
            sources[uri] = source
            versions[uri] = None
        refs = references(client, lib, 0, 1)
        assert refs == expected, (len(refs), refs[:4])
        plan = _rename(client, helper, "helper() uint", "assist", uri=lib)
        changed = _apply_rename_plan(plan, sources, versions)
        assert changed[lib] == "assist() uint: 1\n"
        assert all("lib.assist()" in changed[item["uri"]] for item in expected)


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


def check_generic_scope(qq, cache):
    # The method and free function have separate type-parameter bindings.
    lib = ("struct T: p,q uint\nstruct Box<T>: item T\nBox<T>.z() uint: T.size\n"
           "t() Box<uint>: Box<uint>{1}\nwidth<T>(x T) uint: T.align\n")
    files = {"lib.qq": lib, "app.qq": "import lib\nmain() uint: lib.t().z()+lib.width(1)\n"}
    with _rename_workspace(qq, cache, files) as (root, client):
        uri = (root / "lib.qq").as_uri()
        assert not client.edit("Open", lib, 7, uri)
        refs = references(client, uri, 0, 7)
        assert refs == [], refs
        refs = references(client, uri, 2, 4)
        assert refs == [{"uri": uri, "range": span(2, 17, 18)}], refs
        assert client.definition(2, 17, uri) == {"uri": uri, "range": span(2, 4, 5)}
        assert references(client, uri, 4, 6) == [
            {"uri": uri, "range": span(4, pos, pos + 1)} for pos in (11, 20)
        ]
        plan = _rename(client, lib, "T>.z", "Element", uri=uri)
        changed = _apply_rename_plan(plan, {uri: lib}, {uri: 7})
        assert changed[uri] == lib.replace("Box<T>.z() uint: T.size", "Box<Element>.z() uint: Element.size")

    lib = "const T byte=7\nconst Element uint=7\na<T>(x T) uint: T.size\nb<T>(x T) uint: T.align\n"
    files = {"lib.qq": lib, "app.qq": "import lib\nmain() uint: lib.a(1)+lib.b(1)\n"}
    with _rename_workspace(qq, cache, files) as (root, client):
        uri = (root / "lib.qq").as_uri()
        assert not client.edit("Open", lib, 1, uri)
        assert references(client, uri, 2, 2) == [{"uri": uri, "range": span(2, 7, 8)}]
        plan = _rename(client, lib, "T>", "X", uri=uri)
        changed = _apply_rename_plan(plan, {uri: lib}, {uri: 1})
        assert changed[uri] == lib.replace("a<T>(x T)", "a<X>(x X)")

    lib = "const Element uint=7\nstruct Box<T>: T byte,item T\nBox<T>.z() uint: T.size\nt() Box<uint>: Box<uint>{7,1}\n"
    files = {"lib.qq": lib, "app.qq": "import lib\nmain() uint: lib.t().z()\n"}
    with _rename_workspace(qq, cache, files) as (root, client):
        uri = (root / "lib.qq").as_uri()
        assert not client.edit("Open", lib, 1, uri)
        plan = _rename(client, lib, "T>.z", "Element", uri=uri)
        assert plan.get("error", {}).get("code") == -32803, plan

    lib = "left<T>(x T) uint: T.size\nright<T>(x T) uint: T.align\n"
    files = {"lib.qq": lib, "app.qq": "import lib\nmain() uint: lib.left(1)+lib.right(1)\n"}
    with _rename_workspace(qq, cache, files) as (root, client):
        uri = (root / "lib.qq").as_uri()
        assert not client.edit("Open", lib, 1, uri)
        assert references(client, uri, 0, 5) == [
            {"uri": uri, "range": span(0, 10, 11)},
            {"uri": uri, "range": span(0, 19, 20)},
        ]
        assert references(client, uri, 1, 6) == [
            {"uri": uri, "range": span(1, 11, 12)},
            {"uri": uri, "range": span(1, 20, 21)},
        ]


def check_enum_qualifiers(qq, cache):
    lib = "enum Tag: One, Two\n"
    mid = ("import lib.*\nstruct S: One uint\nstruct A: Tag S\n"
           "param<T>(Tag T) uint: Tag.One\nfield<T>(a T) uint: a.Tag.One\n"
           "literal<T>(x T) Tag: Tag.One\n")
    with _rename_workspace(qq, cache, {"lib.qq": lib, "mid.qq": mid}) as (root, client):
        uri = (root / "lib.qq").as_uri()
        assert not client.edit("Open", lib, 1, uri)
        pos = mid.splitlines()[-1].index("One")
        assert references(client, uri, 0, lib.index("One")) == [
            {"uri": (root / "mid.qq").as_uri(), "range": span(5, pos, pos + 3)}
        ]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-workspace-") as temp:
        cache = Path(temp) / "cache"
        check_uninstantiated_enum_refs(args.qq.resolve(), cache)
        check_references(args.qq.resolve(), cache)
        check_prefix_budget_matrix(args.qq.resolve(), cache)
        check_rename(args.qq.resolve(), cache)
        stale_closed_rename(args.qq.resolve(), cache)
        check_indirect_rename(args.qq.resolve(), cache)
        check_closed_generic_references(args.qq.resolve(), cache)
        check_generic_member_ambiguity(args.qq.resolve(), cache)
        check_generic_member_single_target(args.qq.resolve(), cache)
        check_uninstantiated_generic_refs(args.qq.resolve(), cache)
        check_uninstantiated_generic_receiver_field(args.qq.resolve(), cache)
        check_generic_reference_matrix(args.qq.resolve(), cache)
        check_uninstantiated_generic_const_pattern(args.qq.resolve(), cache)
        check_generic_scope(args.qq.resolve(), cache)
        check_enum_qualifiers(args.qq.resolve(), cache)
        check_generic_pattern_collision(args.qq.resolve(), cache)
    print("LSP workspace references and rename checks passed")
