#!/usr/bin/env python3
"""Keep local and SDK diagnostics portable and literal repair targets replayable."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

if __package__:
    from .cases.guards import CASES
    from .query_session import same, session
else:
    from cases.guards import CASES
    from query_session import same, session

ROOT = Path(__file__).resolve().parents[1]


def check(qq, qqc, work):
    sdk = work / "sdk"
    names = ["std/one/item.qq", "std/two/item.qq"]
    source = b"emit(): print_u(1)\n"
    first = sdk / "one/item.qq"
    local = work / "std/local.qq"
    for file in (first, sdk / "two/item.qq", local):
        file.parent.mkdir(parents=True)
        file.write_bytes(source)
    (work / "main.qq").write_text("import std/one/item as a\nimport std/two/item as b\n"
                                  "main() uses io:\n a.emit()\n b.emit()\n", encoding="utf-8")

    def run(tool, *args, code=1, stdin="", literal=False, plain=False):
        r = subprocess.run([tool, *args], cwd=work, input=stdin, capture_output=True, text=True,
                           env=dict(QQ_STD=str(sdk), QQ_NO_CACHE="1"), timeout=15)
        if plain:
            assert r.returncode == code and not r.stdout, r
            return r.stderr
        assert r.returncode == code and not r.stderr, r
        assert literal or str(work) not in r.stdout, r
        return json.loads(r.stdout)

    def locations(data, expected):
        assert not data["ok"], data
        rows = data["errors"]
        assert sorted(row["file"] for row in rows) == expected, rows
        assert all(row["code"] == "E105" and row["origin"]["file"] == row["file"] for row in rows), rows

    (sdk / "stale.qq").write_bytes(b"read():\n x=1\n p=&x\n x=3\n _=*p\n")
    (work / "caller.qq").write_bytes(b"import std/stale\nmain(): stale.read()\n")
    # Method hints retain the defining SDK directory through a sibling import.
    (sdk / "one/thing.qq").write_bytes(b"struct T: n uint\nget() T: T{3}\n")
    (sdk / "one/wrapper.qq").write_bytes(b"import thing\nvalue() thing.T: thing.get()\n")
    (work / "missing.qq").write_bytes(b"import std/one/wrapper\nf(): _=wrapper.value().missing()\n")
    # The packed origin can lie beyond a long chain of inline fields.
    packed = next(c.code for c in CASES if c.name == "packed_inline_address")
    (sdk / "deep.qq").write_text(packed, encoding="utf-8")
    expected = [(i, s.index("&") + 1) for i, s in enumerate(packed.splitlines(), 1)
                if "&" in s and not s.startswith("aligned(")]
    tools = (qq, qqc) if qqc else (qq,)
    (sdk / "one/mode.qq").write_text("enum Round: HalfEven, HalfUp\nRound.apply() uint: 1\n", encoding="utf-8")
    enum_source = ("import std/one/mode as api\n"
                   "enum Round: HalfEven, HalfUp\n"
                   "sdk_method(r api.Round): r.missing()\n"
                   "sdk_variant() api.Round: api.Round.Bankers\n"
                   "sdk_context() api.Round: .Bankers\n"
                   "local_method(r Round): r.missing()\n"
                   "local_variant() Round: .Bankers\n"
                   "method_typo(r api.Round): r.aply()\n"
                   "variant_typo() api.Round: .HalfUpx\n")
    (work / "enum.qq").write_text(enum_source, encoding="utf-8")
    guide = " (see 'qq std one/mode')"
    method = "type 'Round' has no method 'missing'"
    variant = "unknown enum variant 'Bankers'"
    expected_enum = [
        (3, 28, "E109", method + guide),
        (4, 36, "E107", variant + guide),
        (5, 27, "E107", variant + guide),
        (6, 26, "E109", method),
        (7, 25, "E107", variant),
        (8, 29, "E109", "type 'Round' has no method 'aply' (try 'apply')"),
        (9, 28, "E107", "unknown enum variant 'HalfUpx' (try 'HalfUp')"),
    ]
    for tool in tools:
        rows = run(tool, "check", "--json", "enum.qq")["errors"]
        assert [(e["line"], e["col"], e["code"], e["msg"]) for e in rows] == expected_enum, rows
        assert all(e["file"] == "enum.qq" for e in rows), rows
        assert all("suggest" not in e for e in rows[:-2]), rows
        for e, typo, fix in zip(rows[-2:], ("aply", "HalfUpx"), ("apply", "HalfUp"), strict=True):
            at = enum_source.index(typo)
            assert e["suggest"] == {"p": [at, at + len(typo)], "s": fix}, e
    if os.name == "posix":
        # Adding .qq would exceed the component limit, but the literal SDK file fits.
        leaf = "x" * 255
        (sdk / leaf).write_bytes(b"literal() int: 42\n")
        for tool in tools:
            assert run(tool, "check", "--json", "std/" + leaf, code=0)["ok"]
    for tool in tools:
        row, = run(tool, "check", "--json", "missing.qq")["errors"]
        assert (row["file"], row["line"], row["col"], row["code"]) == ("missing.qq", 2, 24, "E109"), row
        assert row["msg"] == "type 'T' has no method 'missing' (see 'qq std one/thing')", row
        assert f"missing.qq:2:24: error[E109]: {row['msg']}" in run(tool, "check", "missing.qq", plain=True)
        deep = run(tool, "check", "--json", "std/deep")
        locations(deep, ["std/deep.qq"] * len(expected))
        assert [(e["origin"]["line"], e["origin"]["col"]) for e in deep["errors"]] == expected, deep
        for path in (first, local):
            locations(run(tool, "check", "--json", path, literal=True), [str(path)])
            dry = run(tool, "check", "--json", "--fix", "--dry-run", path, literal=True)
            locations(dry, [str(path)])
            edit, = dry["edits"]
            assert (edit["file"], edit["p"], edit["s"]) == (str(path), [6, 6], " uses io"), dry
            assert path.read_bytes() == source
        for command in ("check", "sigs"):
            locations(run(tool, command, "--json", "main.qq"), names)
        locations(run(tool, "check", "--json", "std/one/item"), names[:1])
        err, = run(tool, "check", "--json", "caller.qq")["errors"]
        assert err["code"] == "E130" and err["file"] == "std/stale.qq", err
        assert err["mutation"]["file"] == err["binding"]["file"] == err["file"], err
    locations(run(qq, "serve", "main.qq", code=0, stdin="c\n"), names)
    matches = run(qq, "sym", "emit", "main.qq", "--json", code=0)
    assert sorted(row["file"] for row in matches) == names, matches

    literal = run(qq, "c", "--json", first, literal=True)
    served = run(qq, "serve", first, code=0, stdin="c\n", literal=True)
    assert served == literal, (served, literal)

    # Retain both directories when two local imports have the same name.
    # The first import also reaches a sibling through an implicit reference.
    app = work / "app"
    for directory in ("local/one", "two"):
        (app / directory).mkdir(parents=True)
    (app / "two/item.qq").write_bytes(source)
    (app / "local/one/peer.qq").write_bytes(source)
    (app / "local/one/item.qq").write_bytes(source + b"call() uses io: peer.emit()\n")
    entry = app / "main.qq"
    entry.write_bytes(b"import local/one/item as a\nimport two/item as b\nmain() uses io: a.call()\n")
    expected = ["app/local/one/item.qq", "app/local/one/peer.qq", "app/two/item.qq"]
    for tool in tools:
        for command in ("check", "sigs"):
            locations(run(tool, command, "--json", "app/main.qq"), expected)
        absolute = run(tool, "check", "--json", entry, literal=True)
        locations(absolute, [str(work / name) for name in expected])
    if os.name == "posix":
        (app / "alias").symlink_to("local", target_is_directory=True)
        (app / "alias.qq").write_bytes(b"import alias/one/item\nmain() uses io: item.call()\n")
        for tool in tools:
            locations(run(tool, "check", "--json", "app/alias.qq"), ["app/alias/one/item.qq", "app/alias/one/peer.qq"])

    # Local imports and SDK modules can both resolve in the same graph.
    # Repeating the root must not promote the first import to a literal.
    (sdk / "local.qq").write_bytes(b"other(): print_u(2)\n")
    (sdk / "choose.qq").write_bytes(b"import std/local as c\nchoose() uses io: c.other()\n")
    (work / "shadow.qq").write_bytes(b"import std/local as a\nimport std/choose as b\nmain() uses io: a.emit()\n")
    for tool in tools:
        locations(run(tool, "check", "--json", "shadow.qq", "shadow.qq"), ["./std/local.qq", "std/local.qq"])
        locations(run(tool, "check", "--json", "std/local.qq"), ["std/local.qq"])
        for paths in (("shadow.qq", "std/local.qq"), ("std/local.qq", "shadow.qq")):
            dry = run(tool, "check", "--json", "--fix", "--dry-run", *paths)
            locations(dry, ["./std/local.qq", "std/local.qq"])
            edit, = dry["edits"]
            assert edit["file"] == "./std/local.qq" and edit["p"] == [6, 6], dry
        explicit = run(tool, "check", "--json", "shadow.qq", local, literal=True)
        locations(explicit, sorted([str(local), "std/local.qq"]))

    # A nested SDK file with the same leaf must never provide the lazy prelude.
    (sdk / "str.qq").write_bytes(b"struct Buf: root uint\n")
    (sdk / "one/str.qq").write_bytes(b"struct Buf: child uint\n")
    for a, b in (("str", "one/str"), ("one/str", "str")):
        (work / "prelude.qq").write_text(
            f"import std/{a} as first\nimport std/{b} as second\nf(x *Buf) uint: x.root\n", encoding="utf-8")
        for tool in tools:
            assert run(tool, "check", "--json", "prelude.qq", code=0)["ok"]

    # A custom SDK may live under the manifest entry directory. Only an
    # explicit entry may receive fixes there, even in non-JSON mode.
    manifest = work / "qq.toml"
    manifest.write_bytes(b'entry="main.qq"\nsrc="app"\n')
    for tool in tools:
        dry = run(tool, "check", "--json", "--fix", "--dry-run")
        locations(dry, names)
        assert not dry.get("edits"), dry
        for mode in ("--atomic", "--json"):
            r = subprocess.run([tool, "check", "--fix", mode], cwd=work, env=dict(QQ_STD=str(sdk), QQ_NO_CACHE="1"),
                               capture_output=True, timeout=15)
            assert r.returncode == 1 and first.read_bytes() == (sdk / "two/item.qq").read_bytes() == source, r

    # A manifest entry can also be a writable source in a local SDK checkout.
    manifest.write_bytes(b'entry="sdk/one/item.qq"\nsrc="sdk/one"\n')
    for tool in tools:
        dry = run(tool, "check", "--json", "--fix", "--dry-run", literal=True)
        edit, = dry["edits"]
        locations(dry, [edit["file"]])
        assert (work / edit["file"]).resolve() == first and first.read_bytes() == source, dry
    manifest.unlink()

    if os.name == "posix":
        # Each import can be opened separately. Replaying a composed path
        # with 42 symlinks can fail even though both probes succeeded.
        chain = work / "chain"
        chain.mkdir()
        (chain / "again").symlink_to(".", target_is_directory=True)
        hops = "again/" * 21
        (chain / "start.qq").write_text(f"import {hops}middle\nmain() uses io: middle.f()\n")
        (chain / "middle.qq").write_text(f"import {hops}end\nf() uses io: end.emit()\n")
        (chain / "end.qq").write_bytes(source)
        manifest.write_bytes(b'entry="chain/start.qq"\nsrc="chain"\n')
        for tool in tools:
            dry = run(tool, "check", "--json", "--fix", "--dry-run", literal=True)
            edit, = dry["edits"]
            locations(dry, [edit["file"]])
            target = work / edit["file"]
            assert target.read_bytes() == source and target.samefile(chain / "end.qq"), dry
        manifest.unlink()

        # Only the canonical path changes when both modules have the same bytes.
        (work / "via.qq").write_bytes(b"import std/alias/item as x\nmain() uses io: x.emit()\n")
        link = sdk / "alias"
        with session(qq, work, "via.qq", std=sdk) as query:
            for directory, name in zip(("one", "two"), names):
                link.unlink(missing_ok=True)
                link.symlink_to(directory, target_is_directory=True)
                locations(same(query, "c"), [name])


def check_modules(qq, qqc, work):
    # Both a path dependency inside the SDK and a local std/ directory belong to the project.
    sdk = work / "sdk"
    dep = sdk / "plugins/units"
    project = work / "project"
    dep.mkdir(parents=True)
    (project / "user/std").mkdir(parents=True)
    (project / "qq.toml").write_bytes(b'name="sample"\n[deps]\nunits={path="../sdk/plugins/units"}\n')
    (dep / "qq.toml").write_bytes(b'name="units"\n')
    (dep / "lib.qq").write_bytes(b"struct Buf: peer uint\n")
    (project / "user/std/local.qq").write_bytes(b"get() uint: 41\n")
    (sdk / "mathlib.qq").write_bytes(b"inc(n uint) uint: n+1\n")
    (project / "app.qq").write_bytes(b"import units as pack\nimport user/std/local\nimport std/mathlib\n"
                                      b"value() uint:\n b=pack.Buf{local.get()}\n mathlib.inc(b.peer)\n")

    def query(tool, *args, text=False):
        r = subprocess.run([tool, *args], cwd=project, capture_output=True, text=True, timeout=15,
                           env=dict(QQ_STD=str(sdk), QQ_NO_CACHE="1", QQ_CACHE=str(work / "cache")))
        assert r.returncode == 0 and not r.stderr, r
        return r.stdout if text else json.loads(r.stdout)

    assert query(qq, "sync", "--json")["ok"]
    for tool in filter(None, (qq, qqc)):
        assert query(tool, "check", "--json", "app.qq")["ok"]
        for flags, path, names in (([], "app.qq", ["app", "units", "local", "mathlib"]),
                                   (["--no-std"], "app.qq", ["app", "units", "local"]),
                                   (["--no-std", "--no-deps"], "user/std/local.qq", ["local"]),
                                   (["--no-std", "--no-deps"], "../sdk/mathlib.qq", [])):
            for layout in ([], ["--layout"]):
                rows = query(tool, "sigs", "--json", *flags, *layout, path)["modules"]
                assert [m["name"] for m in rows] == names, rows
    assert [m["m"] for m in query(qq, "map", "--json", "--no-std", "app.qq")["mods"]] == ["app", "units", "local"]
    doc = query(qq, "doc", "--no-std", "app.qq", text=True)
    assert "# units" in doc and "# local" in doc and "# mathlib" not in doc, doc


def check_serve_reparse(qq, work):
    standard = work / "standard"
    standard.mkdir(parents=True)
    entry = standard / "main.qq"
    source = "import std/str\nmain() uses alloc:\n use b=str.buf_new()\n _=b.as_str().len\n"
    entry.write_text(source, encoding="utf-8")
    with session(qq, standard, "main.qq", raw=True) as query:
        refs = "refs str.is_space"
        before = json.loads(same(query, refs))["out"]
        assert before and {r["file"] for r in before} == {"std/str.qq"}, before
        entry.write_text(source + " b.missing()\n", encoding="utf-8")
        errors = json.loads(same(query, "c"))["errors"]
        hint, = [e for e in errors if e["code"] == "E109"]
        assert hint["msg"].endswith("(see 'qq std str')"), hint
        assert json.loads(same(query, refs))["out"] == before

    local = work / "local"
    (local / "std").mkdir(parents=True)
    sdk = local / "sdk"
    sdk.mkdir()
    (local / "std/local.qq").write_text("emit(): print_u(1)\n", encoding="utf-8")
    (sdk / "local.qq").write_text("emit(): print_u(2)\n", encoding="utf-8")
    (sdk / "choose.qq").write_text("import std/local as c\nrun() uses io: c.emit()\n", encoding="utf-8")
    entry = local / "main.qq"
    imports = "import std/local as project\nimport std/choose as sdk\n"
    body = "main() uses io:\n project.emit()\n sdk.run()\n"
    entry.write_text(imports + body, encoding="utf-8")
    with session(qq, local, "main.qq", std=sdk, raw=True) as query:
        refs = "refs emit"
        before = json.loads(same(query, refs))["out"]
        expected = {"./std/local.qq", "std/local.qq"}
        assert {r["file"] for r in before} == {"main.qq", "std/choose.qq"}, before
        initial = json.loads(same(query, "c"))
        assert {e["file"] for e in initial["errors"] if e["code"] == "E105"} == expected, initial
        entry.write_text(imports + "count=1\n" + body, encoding="utf-8")
        changed = json.loads(same(query, "c"))
        assert {e["file"] for e in changed["errors"] if e["code"] == "E105"} == expected, changed
        assert {r["file"] for r in json.loads(same(query, refs))["out"]} == {"main.qq", "std/choose.qq"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        tools = args.qq.resolve(), args.qqc and args.qqc.resolve()
        check(*tools, Path(tmp).resolve())
        check_modules(*tools, Path(tmp).resolve() / "modules")
        check_serve_reparse(tools[0], Path(tmp).resolve() / "reshape")
    print("SDK diagnostic and repair paths passed")
