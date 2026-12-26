"""LSP checks for loaded workspaces, imports and function analysis."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

if __package__:
    from .lsp_harness import Client, RENAME_CAPABILITIES, ROOT, span, stdio_process, units
else:
    from lsp_harness import Client, RENAME_CAPABILITIES, ROOT, span, stdio_process, units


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
    # Definitions in the on-disk cache use canonical paths.
    cached = cached.resolve()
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
