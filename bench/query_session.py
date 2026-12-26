#!/usr/bin/env python3
"""Run parity checks by default, paired timings with --bench, or both with --check --bench."""
import argparse
import json
import os
import select
import shutil
import statistics
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRY = "selfhost/src/main.qq"


@contextmanager
def stdio_process(argv, *, env, cwd=None, expected_stderr=b""):
    with tempfile.TemporaryFile() as err, subprocess.Popen(
        argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err
    ) as proc:
        try:
            yield proc
            proc.stdin.close()
            status = proc.wait(timeout=10)
            err.seek(0)
            stderr = err.read(500)
            assert status == 0 and stderr == expected_stderr, (argv, status, stderr)
            trailing = proc.stdout.read(500)
            assert not trailing, (argv, trailing)
        finally:
            if proc.poll() is None:
                proc.kill()


@contextmanager
def session(qq, cwd, *entries, std=ROOT / "std", expected_stderr=b"", raw=False):
    env = dict(os.environ, QQ_STD=str(std))
    with stdio_process([qq, "serve", *entries], cwd=cwd, env=env, expected_stderr=expected_stderr) as proc:
        def request(cmd, fresh=False):
            # An argv tuple preserves spaces within a specialization such as id<(uint, bool)>.
            line = cmd if isinstance(cmd, str) else " ".join(cmd)
            if fresh and raw:
                cold = subprocess.run([qq, "serve", *entries], cwd=cwd, env=env, input=(line + "\n").encode(),
                                      capture_output=True, timeout=15)
                assert cold.returncode == 0 and cold.stderr == expected_stderr, (line, cold.stderr[:400])
                return cold.stdout
            if fresh:
                rows = line.startswith(("impact ", "refs ", "find "))
                structured = line in ("c", "safety", "cost") or line.startswith(("ownership ", "cost ")) or rows
                args = cmd.split() if isinstance(cmd, str) else list(cmd)
                if structured:
                    args.append("--json")
                roots = () if line.startswith("find ") else entries
                one = subprocess.run([qq, *args, *roots], cwd=cwd, env=env, capture_output=True, timeout=15)
                assert one.stderr == expected_stderr, (line, one.stderr[:500])
                if structured:
                    result = json.loads(one.stdout)
                    if rows and one.returncode == 0:
                        return {"ok": True, "out": result}
                    assert result["ok"] == (one.returncode == 0)
                    return result
                assert one.returncode == 0, (line, one.stdout[:500])
                return {"ok": True, "out": one.stdout.decode()}
            proc.stdin.write((line + "\n").encode())
            proc.stdin.flush()
            assert select.select([proc.stdout], [], [], 15)[0], ("timeout", line)
            reply = proc.stdout.readline()
            assert reply, (line, proc.poll())
            return reply if raw else json.loads(reply)

        yield request


def same(query, *requests, expected=None):
    # Keep one fresh answer per command. Share it only for an exact repeat of the same inputs.
    if expected is None:
        expected = {}
    for cmd in requests:
        live = query(cmd)
        if cmd not in expected:
            expected[cmd] = query(cmd, True)
        cold = expected[cmd]
        assert live == cold, (cmd, str(live)[:400], str(cold)[:400])
    return live


def check_import_targets(qq, cwd):
    sdk = cwd / "libqq"
    sdk.mkdir()
    (cwd / "amount.qq").write_text("local() uint: 10\n")
    (sdk / "amount.qq").write_text("remote() uint: 42\n")
    entry = cwd / "main.qq"
    imports = ["import amount as a", 'import "std/amount.qq" as b']
    with session(qq, cwd, "main.qq", std=sdk) as query:
        for order in [imports, imports[::-1], imports]:
            entry.write_text("\n".join(order) + "\nmain(): assert(a.local()+b.remote()==52)\n")
            assert same(query, "c")["ok"]
            hints = same(query, "x main")["out"]
            assert ".local() uint" in hints and ".remote() uint" in hints, hints
            result = subprocess.check_output([qq, "map", "--json", "main.qq"], cwd=cwd,
                                             env=dict(os.environ, QQ_STD=str(sdk)), timeout=10)
            mods = json.loads(result)["mods"]
            assert set(mods[0]["e"]) == {m["m"] for m in mods[1:]} and len(mods[0]["e"]) == 2
            for mod in mods[1:]:
                assert mod["m"].isidentifier()
                name = mod["m"] + "." + mod["fn"][0]["n"]
                hits = same(query, "refs " + name)["out"]
                assert [(h["file"], h["line"], h["in"]) for h in hits] == [("main.qq", 3, "main")]
                assert same(query, "refs " + name + " --count")["out"] == 1
                assert same(query, "impact " + name + " --count")["out"] == 1

        # A wildcard cannot bind an inaccessible SDK helper ahead of a public peer.
        (sdk / "prices.qq").write_text("pkg local() uint: 3\n")
        entry.write_text("import std/prices.*\nimport amount.*\nmain() uint: local()\n")
        assert same(query, "c")["ok"]
        assert same(query, "refs prices.local")["out"] == []
        assert same(query, "refs amount.local --count")["out"] == 1
        hints = same(query, "x main")["out"]
        assert "amount.local()" in hints and "prices.local()" not in hints, hints

        # A cached caller must re-resolve both the imported bound and the call under .len.
        entry.write_text("import shape.*\nread(a byte[Header.size]) uint: a.len\nmain():\n n=read(make())\n assert(n==make().len)\n")
        for ty in ("word", "half", "word"):
            (cwd / "shape.qq").write_text(f"struct Header: n {ty}\nmake() byte[4] {{ data byte[4]; data }}\n")
            assert same(query, "c")["ok"] == (ty == "word")
            if ty == "word":
                assert same(query, "refs shape.make --count")["out"] == 2
                assert same(query, "refs shape.Header --count")["out"] == 1

        # Qualified references follow the bound's namespace and local type parameters.
        (cwd / "shape.qq").write_text('struct Header: n word\nconst LABEL="abc"\nconst LENGTH=3\n')
        bounds = "head(a byte[Header.size],b byte[LABEL.len],c byte[LENGTH]) uint: a.len+b.len+c.len\n"
        shadow = 'struct Header: n byte\nconst LABEL="ok"\nconst LENGTH=2\n'
        for local in ("", shadow, "const Header=1\nstruct LABEL: n word\nstruct LENGTH: n byte\n"):
            entry.write_text("import shape.*\n" + local + bounds + "read<Header>() uint { a byte[Header.align]; a.len }\n")
            assert same(query, "c")["ok"]
            for name in ("Header", "LABEL", "LENGTH"):
                assert same(query, f"refs shape.{name} --count")["out"] == int(local != shadow)

        # The same bridge needs an implicit peer only when no earlier module supplied that name.
        (cwd / "bridge.qq").write_text("read() uint: amount.local()\n")
        (cwd / "otherroot.qq").write_text("local() uint: 1\n")
        for first in ("amount", "otherroot", "amount"):
            entry.write_text(f"import {first} as a\nimport bridge\nmain(): assert(a.local()+bridge.read()>0)\n")
            assert same(query, "c")["ok"]

        # Both import paths reach the same SDK file. Its peer is in the SDK, even under the project.
        (sdk / "sub").mkdir()
        (sdk / "sub/calc.qq").write_text("import amount: remote\nvalue() uint: remote()\n")
        for base in ("std", "libqq", "std"):
            entry.write_text(f"import {base}/sub/calc\nmain(): assert(calc.value()==42)\n")
            assert same(query, "c")["ok"]

        # Unchanged entry, disappearing dependency. A sibling of the same name must never take its place.
        folder = cwd / "other"
        folder.mkdir()
        dep = folder / "amount.qq"
        entry.write_text("import amount as a\nimport other/amount as b\nmain(): assert(a.local()+b.local()==52)\n")
        for present in (False, True, False, True):
            if present:
                dep.write_text("local() uint: 42\n")
            elif dep.exists():
                dep.unlink()
            result = same(query, "c")
            assert result["ok"] == present
            if present:
                assert same(query, "refs other_amount.local --count")["out"] == 1
            else:
                assert result["errors"][0]["code"] == "E108"

        # A new SDK spelling candidate changes the hint even when the import stays unresolved.
        entry.write_text("import std/amunt\nmain(): _=1\n")
        ambiguous = sdk / "amont.qq"
        for added, hint in ((False, "try 'std/amount'"), (True, "list modules with 'qq std'"),
                            (False, "try 'std/amount'")):
            if added:
                ambiguous.write_text("remote() uint: 7\n")
            else:
                ambiguous.unlink(missing_ok=True)
            result = same(query, "c", "c")
            assert not result["ok"] and result["errors"][0]["msg"] == f"unknown module 'std/amunt' ({hint})"

    # A literal CLI path takes precedence over an SDK fallback on each request.
    (cwd / "std").mkdir()
    for arg in ("std/amount", "std/amount.qq"):
        with session(qq, cwd, arg, std=sdk) as query:
            assert same(query, "c", "impact remote")["ok"]
            (cwd / arg).write_text("here() uint: 7\n")
            assert same(query, "c", "impact here")["ok"]
            (cwd / arg).unlink()
            assert same(query, "c", "impact remote")["ok"]

    indexed = cwd / "membership"
    indexed.mkdir()
    check_import_membership(qq, indexed)


def check_import_membership(qq, cwd):
    (cwd / "types.qq").write_text("struct Shared: n uint\n")
    calls, other, main = (cwd / name for name in ("calls.qq", "other.qq", "main.qq"))
    calls.write_text("Shared() uint: 7\n")
    other.write_text("unused() uint: 0\n")
    prefixes = ("import types.*\nimport calls.*\n", "import calls.*\nimport types.*\n")
    with session(qq, cwd, "main.qq") as query:
        # Separate namespaces can supply a type and a function with the same spelling.
        for prefix in prefixes:
            main.write_text(prefix + "main():\n x=Shared{1}\n assert(x.n+Shared()==8)\n")
            assert same(query, "c")["ok"]
            for command in ("refs types.Shared --count", "refs calls.Shared --count"):
                assert same(query, command)["out"] > 0
        main.write_text(prefixes[0] + "import other.*\nmain(): _=Shared{1}\n")
        for present in (True, False, True, False):
            other.write_text("struct Shared: n uint\n" if present else "unused() uint: 0\n")
            result = same(query, "c")
            assert result["ok"] != present, result
            if present:
                assert any(error["code"] == "E118" for error in result["errors"]), result
    sdk = cwd / "sdk"
    sdk.mkdir()
    (sdk / "hidden.qq").write_text("pkg struct Shared: n uint\npkg pick() uint: 9\n_private() uint: 1\n")
    calls.write_text("pick() uint: 7\n")
    with session(qq, cwd, "main.qq", std=sdk) as query:
        for prefix in ("import std/hidden.*\nimport calls.*\nimport types.*\n",
                       "import types.*\nimport calls.*\nimport std/hidden.*\n"):
            main.write_text(prefix + "main():\n x=Shared{1}\n assert(x.n+pick()==8)\n")
            assert same(query, "c")["ok"]
            assert same(query, "refs hidden.Shared --count")["out"] == 0
            assert same(query, "refs hidden.pick --count")["out"] == 0
        main.write_text("import std/hidden: _private\nmain(): _=_private()\n")
        result = same(query, "c")
        assert not result["ok"] and any(error["code"] == "E113" for error in result["errors"]), result
    (cwd / "helper.qq").write_text("struct Box<T>: item T\nid<T>(x T) T: x\n")
    source = ("import helper.*\nwarm():\n _=Box<word>{1}\n _=Box<half>{2}\n _=id<word>(1)\n _=id<half>(2)\n"
              "work():\n _=Box<word>{1}\n _=id<word>(1)\nmain(): work()\n")
    body = "work():\n _=Box<word>{1}\n _=id<word>(1)"
    variants = [source]
    # Existing specializations permit overlays. Unseen types and errors require full resets.
    for kind in ("half", "byte", "half", "word", "bool", "word", "half"):
        variants.append(source.replace(body, body.replace("word", kind)))
    assert all(len(text) == len(source) for text in variants)
    with session(qq, cwd, "main.qq") as query:
        for i, text in enumerate(variants):
            main.write_text(text)
            result = same(query, "c")
            assert result["ok"] == (i != 5), (i, result)
            same(query, "cost", "ownership helper.id<word> --full", "x work", "refs helper.id", "impact helper.id")


def check_link_targets(qq, cwd):
    # Identical directory entries and source bytes can resolve to different roots.
    for name in ("a", "b"):
        d = cwd / name / "lib"
        d.mkdir(parents=True)
        (d / "widget.qq").write_text("struct Item: n uint\nwho() uint: 1\n")
        (d / "read.qq").write_text("import widget\nread() uint: widget.Item{1}.n\n")
    link = cwd / "via"

    def point(name):
        link.unlink(missing_ok=True)
        link.symlink_to(name, target_is_directory=True)

    with session(qq, cwd, "via/lib/widget.qq", "b/lib/widget.qq") as query:
        for name, count in (("a", 2), ("b", 1), ("a", 2)):
            point(name)
            assert same(query, "s")["out"].count("who()") == count
            assert same(query, "x who")["out"].count("(fn who)") == count
    for entry, std in (("via", "a"), ("a", "via")):
        with session(qq, cwd, f"{entry}/lib/read.qq", std=cwd / std / "lib") as query:
            for name in ("a", "b", "a"):
                point(name)
                assert same(query, "c")["ok"] == (name == "b")
            if std == "via":
                link.unlink()
                assert same(query, "c")["ok"]
                point("a")
                assert not same(query, "c")["ok"]

    # A direct link as QQ_STD must follow installation changes, just like a linked parent.
    (cwd / "main.qq").write_text("import std/widget\nmain(): assert(widget.who()==1)\n")
    for suffix in ("", "/", "/."):
        point("a/lib")
        with session(qq, cwd, "main.qq", std=str(link) + suffix) as query:
            assert same(query, "c")["ok"]
    with session(qq, cwd, "a/lib/read.qq", std=link) as query:
        for name in ("a/lib", "b/lib", "a/lib"):
            point(name)
            assert same(query, "c")["ok"] == (name == "b/lib")
        link.unlink()
        assert same(query, "c")["ok"]


def check_project_changes(qq, cwd):
    src = cwd / "src"
    (src / "app").mkdir(parents=True)
    mf = cwd / "qq.toml"
    inner = src / "qq.toml"
    inner.write_bytes(b"")
    entry = src / "app" / "main.qq"
    valid = 'entry="src/app/main.qq"\n'
    mf.write_text(valid)
    with session(qq, entry.parent) as query:
        assert "missing project entry" in query("c")["err"]
    # Relative and implicit roots still depend on the manifest above cwd.
    (src / "helper.qq").write_text("value() uint: 1\n")
    entry.write_text("import helper\nmain(): _=helper.value()\n")
    # The entry may have a closer manifest than the one that selected it.
    with session(qq, cwd) as query:
        assert same(query, "c", "c")["ok"]
        inner.write_text('entry="../outside.qq"\n')
        assert not same(query, "c")["ok"]
        inner.write_bytes(b"")
        assert same(query, "c")["ok"]
        # Bare imports probe the project lock before resolving a local helper.
        lock = cwd / "qq.lock"
        lock.touch()
        assert same(query, "c", "c")["ok"]
        lock.write_text("[[pkg]]\nbad\n")
        assert not same(query, "c")["ok"]
        lock.unlink()
        assert same(query, "c")["ok"]
    for roots in ((), (entry.name,)):
        with session(qq, entry.parent, *roots) as query:
            assert same(query, "c")["ok"]
            mf.write_text(valid + 'src="other"\n')
            assert not same(query, "c")["ok"]
            mf.write_text(valid)
            assert same(query, "c")["ok"]
    deep = entry.parent / ("d/" * 32)
    deep.mkdir(parents=True)
    with session(qq, deep) as query:
        assert same(query, "c")["ok"]
    # Enough roots to exercise concurrent verification, with a partial batch at the end.
    paths = [src / f"unit{i}.qq" for i in range(35)]
    for i, path in enumerate(paths):
        path.write_text(f"f{i}() uint: 1\n")
    with session(qq, cwd, *(f"src/{p.name}" for p in paths)) as query:
        assert same(query, "c")["ok"]
        # An empty manifest leaves the parent manifest in effect.
        mf.write_text('entry="../outside.qq"\n')
        assert not same(query, "c")["ok"]
        inner.unlink()
        mf.write_text(valid)
        assert same(query, "c")["ok"]
        entry.unlink()
        entry.symlink_to(paths[0])
        assert not same(query, "c")["ok"]
        entry.unlink()
        entry.write_text("main(): _=0\n")
        assert same(query, "c")["ok"]
        for p in (paths[0], paths[17], paths[-1]):
            text = p.read_text()
            p.write_text(text.replace(": 1", ": z"))
            assert not same(query, "c")["ok"]
            p.write_text(text)
            assert same(query, "c")["ok"]

        # Compare the first byte of a second chunk and require EOF after an exact multiple.
        path = paths[17]
        prefix = b"//" + b"\nf17() uint: ".rjust(65536 - 2)
        ok = (prefix + b"1").ljust(131072)
        changed = (prefix + b"z").ljust(131072)
        stamp = path.stat().st_mtime_ns
        for data, valid in ((ok, True), (changed, False), (ok, True), (ok + b"z", False), (ok, True)):
            path.write_bytes(data)
            os.utime(path, ns=(stamp, stamp))
            assert same(query, "c")["ok"] == valid

    # Reuse the unchanged suffix only while a root edit keeps package membership intact.
    lib = src / "group" / "data" / "lib.qq"
    lib.parent.mkdir(parents=True)
    lib.write_text("pkg value() uint: 7\n")
    boundary = lib.parent.parent / "qq.toml"
    with session(qq, cwd, "src/app/main.qq", "src/group/data/lib.qq") as query:
        revisions = {}
        for tag in ("", "pkg ", ""):
            for delta in ("", "+1", "+2", ""):
                source = f"{tag}read() uint: lib.value(){delta}\nmain() uint: read()\n"
                entry.write_text(source)
                assert same(query, "c", "x read", "c", expected=revisions.setdefault(source, {}))["ok"]
        boundary.write_text('src="data"\n')
        entry.write_text("main() uint: lib.value()\n")
        assert not same(query, "c")["ok"]
        boundary.unlink()
        assert same(query, "c")["ok"]


def check_root_edits(qq, cwd):
    entry, peer = cwd / "main.qq", cwd / "west.qq"
    helper = "read() uint: 1\nsend() uint uses io { print_u(2); 2 }\n"
    (cwd / "east.qq").write_text(helper)
    peer.write_text(helper)
    text = r"""import west
const TAG="a\n"
width(x byte[TAG.len]) uint: x.len
render() uses alloc:
 data byte[2]
 msg=f"item\t{west.read()}"
 assert(msg.len>width(data))
"""
    with session(qq, cwd, entry.name) as query:
        for mod in ("east", "west"):
            entry.write_text(text.replace("west", mod))
            assert same(query, "c", "x render", f"impact {mod}.read --count")["out"] == 1
        # Same source size and node counts, different decoded length.
        entry.write_text(text.replace(r"a\n", "abc"))
        assert same(query, "c")["errors"][0]["code"] == "E116"
        entry.write_text(text)
        assert same(query, "x render", "c")["ok"]
        # An edit to both files must also invalidate the transitive effect check.
        peer.write_text(helper.replace("read", "give").replace("send", "read"))
        entry.write_text(text.replace("item", "name"))
        assert same(query, "c")["errors"][0]["code"] == "E105"
        fixed = text.replace("read()", "give()")
        entry.write_text(fixed)
        assert same(query, "cost", "refs west.give", "c")["ok"]
        entry.write_text(fixed + "other(\n")
        assert not same(query, "c")["ok"]
        for extra, count in (("other() uses alloc: render()\n", 2), ("", 1)):
            entry.write_text(fixed + extra)
            assert same(query, "c", "s", "impact west.give --count")["out"] == count

        # Grow past the initial declaration capacity and rename an import.
        renamed = fixed.replace("import west", "import west as w").replace("west.give", "w.give")
        more = "".join(f"more{i}() uint: w.give()\n" for i in range(96))
        for source, hits in ((renamed + more, 97), (fixed, 1)):
            entry.write_text(source)
            assert same(query, "c", "refs west.give --count")["out"] == hits

        entry.write_text(fixed.replace("west.give()", r'"\xQ0"'))
        err, = same(query, "c")["errors"]
        assert (err["code"], err["line"], err["col"]) == ("E007", 6, 15), err

        # A new last declaration can hide a prelude name or introduce an implicit peer.
        shadow = "struct Vec<T>: len uint\n"
        load = "peek() uint: east.read()\n"
        revisions = {}
        # Renaming alone changes dependencies without changing any table lengths.
        for extra in ("", shadow, shadow.replace("Vec", "Box"), shadow, "", load, load.replace("east.read", "west.give"), load, ""):
            entry.write_text("import west\nget(v const *Vec<uint>) uint: v.len\n" + extra)
            expected = revisions.setdefault(extra, {})
            assert same(query, "c", expected=expected)["ok"]
            assert bool(same(query, "refs vec.Vec --count", expected=expected)["out"]) == (extra != shadow)
            assert same(query, "refs east.read --count", expected=expected)["out"] == int(extra == load)

    # Recheck an unchanged caller when the second root returns a different borrow.
    entry.write_text("import west\nforward(a,b str) str: west.pick(a,b)\n")
    with session(qq, cwd, entry.name, peer.name) as query:
        for source in ("a", "b", "a"):
            peer.write_text(f"pick(a,b str) str: {source}\n")
            assert same(query, "x west.pick", "c", "ownership forward")["return_from"] == [source]


def check_ref_order(qq, cwd):
    # Reverse input order and two calls per line exercise path ranking and deduplication.
    (cwd / "items.qq").write_text("struct Item: n uint\nItem.value() uint: n\n")
    for stem in ("zeta", "alpha"):
        body = "".join(f"f{i}(x items.Item) uint: x.value()+x.value()\n" for i in range(18))
        (cwd / f"{stem}.qq").write_text("import items\n" + body)
    with session(qq, cwd, "zeta.qq", "alpha.qq") as query:
        text = same(query, "c", "x items.Item.value")["out"]
        refs = text.split("// refs (36)\n")[1].splitlines()
        assert [r.split(" ")[0] for r in refs[:-1]] == [
            f"{stem}.qq:{i+2}" for stem in ("alpha", "zeta") for i in range(18)
        ][:25]
        assert refs[-1] == "... +11 more"
    # Imports are visited first even when they appear after the declarations.
    (cwd / "late.qq").write_text("id(x Item) Item: x\nother(\n x Item, y Item\n) Item: y\nimport items: Item\n")
    with session(qq, cwd, "late.qq") as query:
        same(query, "c", "x items.Item")
        hits = same(query, "refs Item")["out"]
        assert [(h["line"], h["col"]) for h in hits] == [(1, 1), (2, 1), (3, 2), (5, 15)]

    # Two receivers on one line can refer to names on different lines.
    with session(qq, cwd, "calls.qq") as query:
        for name, label in (("read", "é🙂"), ("give", "😀漢"), ("read", "π😀漢")):
            (cwd / "peer.qq").write_bytes(f"{name}() uint: 7\r\n".encode())
            prefix = f'main() {{ _="{label}"; _=p.'
            line, tail = f"{prefix}{name}(); _=(p.", f"  {name}()) }}"
            (cwd / "calls.qq").write_bytes(f"import peer as p\r\n{line}\r\n{tail}\r\n".encode())
            assert same(query, "c")["ok"]
            rows = same(query, f"refs peer.{name}")["out"]
            assert [(r["line"], r["col"], r["src"]) for r in rows] == [
                (2, len(prefix.encode()) + 1, line), (3, 3, tail.strip())], rows
            assert same(query, f"refs peer.{name} --count")["out"] == 2
        (cwd / "calls.qq").write_text("enum Mood: Hot, Cold\npick() Mood: .Hot\n")
        hit, = same(query, "refs Mood.Hot")["out"]
        assert (hit["line"], hit["col"]) == (2, 15), hit

    # Receiver hints must follow local scope in fresh and cached queries.
    entry = cwd / "scope.qq"
    (cwd / "library.qq").write_text("read() uint: 9\n")
    (cwd / "factory.qq").write_text("struct A: n uint\nA.read() uint: n\nA.close(): _=0\nnew() A: A{3}\npool_new() A: A{4}\n")
    (cwd / "choice.qq").write_text("pick<X>(n X) X: n\n")
    types = "struct A: n uint\nA.read() uint: n\nstruct B: n uint\nB.read() uint: n\n"
    with session(qq, cwd, entry.name) as query:
        def check_refs(text, expected, ok=True):
            entry.write_text(text)
            assert same(query, "c")["ok"] == ok
            for name, lines in expected.items():
                rows = same(query, "refs " + name)["out"]
                actual = [r["line"] for r in rows if r["file"] == entry.name]
                assert actual == lines, (name, actual, lines)

        # A default refers to declarations in its module, never to generated call arguments.
        (cwd / "limits.qq").write_text("const LIMIT=8\nstruct Header: n word\n")
        check_refs("import limits as cfg\nvalue(cfg uint,n uint=cfg.LIMIT) uint: n+cfg\n"
                   "run() uint: value(1)+value(2)\n", {"limits.LIMIT": [2]})
        check_refs("import limits.*\nstruct T: LIMIT uint\nT.read(n uint=LIMIT) uint: n\n"
                   "width<Header>(n uint=Header.size) uint: n\n", {"limits.LIMIT": [3], "T.LIMIT": [], "limits.Header": []})
        check_refs("import limits: LIMIT\nconst LIMIT=9\nread(n uint=LIMIT) uint: n\n",
                   {"limits.LIMIT": [1], "scope.LIMIT": [3]})

        # The RHS sees the old field, the block sees the new local.
        body = types + """struct T: item A, n uint
T.pick(n uint) uint:
 if n>0:
  BIND
  _=item.read()
 n+item.read()
T.forward() uint: pick(3)
"""
        for bind in ("n,item=(item.read(),B{n})", "n,item:=(item.read(),B{n})", "n=item.read(); item B=B{n}"):
            check_refs(body.replace("BIND", bind), {"A.read": [8, 10], "B.read": [9], "T.item": [8, 10],
                                                   "T.pick": [11], "T.n": []})
            text = same(query, "x T.pick")["out"]
            assert "A.read() uint" in text and "B.read() uint" in text
        for op in ("=", ":="):
            check_refs(types + f"struct T: a A, b B\nT.swap() uint:\n a,b{op}(b,a)\n x=a.read()\n x+b.read()\n",
                       {"T.a": [7], "T.b": [7], "B.read": [8], "A.read": [9]})
        check_refs(body.replace("BIND", "n,item=pair(item.read())") +
                   "pair(n uint) (uint,B): (n,B{n})\nbad() uint: false\n", {"B.read": [9]}, ok=False)
        assert "B.read() uint" in same(query, "x T.pick")["out"]
        check_refs(body.replace("BIND", "n,item=pair(item)") +
                   "pair<B>(v B) (uint,B): (1,v)\npick<X>(n X) X: n\n"
                   "copy<B>(v B) uint { local=v; local.read() }\nmain() uint: copy(A{1})\n"
                   "enum Mood: Hot, Cold\nMood.flip() Mood: .Cold\nstruct F: pick uint\nF.get() uint: pick(3)\n",
                   {"A.read": [9, 10, 14], "Mood.Cold": [17], "scope.pick": [11, 19], "T.pick": [], "F.pick": []})
        assert "B.read() uint" not in same(query, "x T.pick")["out"]
        for owner in ("T.forward", "F.get"):
            assert "pick<X>(" in same(query, "x " + owner)["out"]
        # A closure captures named locals, never an implicit receiver field.
        check_refs("import library as r\nstruct A: n uint\nA.read() uint: n\nstruct T: r A\n"
                   "invoke(cb Fn() uint) uint: cb()\nT.outer() uint:\n first=r.read()\n first+invoke(|| r.read())\n"
                   "T.capture(r A) uint: invoke(|| r.read())\npick() uint: 2\nT.pick() uint: 1\n"
                   "T.nested() uint: invoke(|| pick())\nmut count uint=1\nrun() uint uses state:\n count=2\n pick=|| 1\n count+pick()\n",
                   {"A.read": [7, 9], "library.read": [8], "T.r": [7], "T.pick": [], "scope.pick": [12], "scope.count": [15, 17]})
        text = same(query, "x T.outer")["out"]
        assert "A.read() uint" in text and "library.read() uint" in text
        assert "T.pick() uint" not in same(query, "x T.nested")["out"]
        for bind in ("out=vec.new()", "use out=vec.new()", "temp=vec.new(); out=temp", "temp=vec.new(); out,_=(temp,0)"):
            check_refs("import factory as vec\nimport choice: pick\nstruct T: n uint\nT.pick(n uint) uint: n+1\n"
                       "T.work() uint { " + bind + "; pick(out.read()) }\n",
                       {"factory.A.read": [5], "choice.pick": [2, 5], "T.pick": []})
            assert "choice.pick<X>(" in same(query, "x T.work")["out"]
        check_refs("import factory: pool_new\nwork() uint { a=pool_new(); a.read() }\n",
                   {"factory.A.read": [2], "factory.pool_new": [1, 2]})
        check_refs("import choice: pick\nstruct F: pick fn(uint) uint\n"
                   "F.run() uint: pick(1)\nF.direct() uint: choice.pick<uint>(1)\nstruct G: n uint\n"
                   "G.pick<X>(x X) uint: 4\nG.run() uint: pick(3)\nG.direct() uint: pick<uint>(3)\n",
                   {"F.pick": [3], "G.pick": [8], "choice.pick": [1, 4, 7]})
        assert "choice.pick<X>(" not in same(query, "x F.run")["out"]
        assert "G.pick<X>(" in same(query, "x G.direct")["out"]
        check_refs("import library\nrun() uses alloc:\n use library=vec.new<uint>()\n library.push(1)\n",
                   {"Vec.push": [4], "Buf.push": [], "library.push": []})
        assert "vec.Vec<T>.push(" in same(query, "x run")["out"]


def check_sigs(qq, cwd):
    dep = cwd / "helper.qq"
    dep.write_text("import std/str\nenum Event: Moved(int)\n"
                   "progress() uses alloc:\n marks=str.buf_new()\n"
                   ' move |n uint| { marks.push("."); marks.len+n }\n')
    literal = r'"café 東京😀: \"quoted\"\\line\n\t"'
    (cwd / "main.qq").write_text("""import helper
struct Box<T>: val T
boxed<T>(val T) Box<T>: Box<T>{val}
wrapped() uses alloc: boxed(helper.progress())
enum Tag<T>: Some(T), End
enum Event: Stop, Moved(x, y uint), Label(str)
enum Switch: Off, On
enum Empty {}
enum _Hidden: Secret(str)
Box.value() T: val
Tag<T>.present() bool: match self { Tag.Some(_): true, Tag.End: false }
echo(x Tag<Box<byte>>) Tag<Box<byte>>: x
Box<X>.other<U>(x U) U: x
note() str: r"first
// final"
label() str.Buf uses alloc: f"one={
1
}"
""" + f"const NOTE={literal}\n")
    symbol = subprocess.check_output([qq, "sym", "NOTE", "--json", "main.qq"], cwd=cwd, timeout=10)
    assert json.loads(symbol)["src"] == f"const NOTE={literal}\n"
    with session(qq, cwd, "main.qq") as query:
        assert 'r"first\n// final"' in same(query, "x note")["out"]
        progress = full_ownership(query, "helper.progress", "progress() uses alloc")
        assert progress["return_owning"] and progress["return_type"] == "<closure(n) uint uses alloc>"
        wrapped = full_ownership(query, "wrapped", "wrapped() uses alloc")
        assert wrapped["return_owning"] and wrapped["return_type"] == f"Box<{progress['return_type']}>"
        assert 'f"one={\n1\n}"' in same(query, "x label")["out"]
    for flags in (["--no-deps"], [], ["--layout"]):
        raw = subprocess.check_output([qq, "sigs", "--json", *flags, "main.qq"], cwd=cwd, timeout=10,
                                      env=dict(os.environ, QQ_STD=str(ROOT / "std")))
        mods = {m["name"]: m for m in json.loads(raw)["modules"]}
        mod = mods["main"]
        assert mod["consts"][0]["val"] == literal
        enums = {e["name"]: e for e in mod["enums"]}
        assert mod["structs"][0]["type_params"] == enums["Tag"]["type_params"] == ["T"]
        assert enums["Tag"]["payloads"] == [{"name": "Some", "fields": [{"name": "_0", "ty": "T"}]}]
        assert enums["Event"]["variants"] == ["Stop", "Moved", "Label"]
        assert enums["Event"]["payloads"] == [
            {"name": "Moved", "fields": [{"name": "x", "ty": "uint"}, {"name": "y", "ty": "uint"}]},
            {"name": "Label", "fields": [{"name": "_0", "ty": "str"}]},
        ]
        assert "payloads" not in enums["Switch"] and "payloads" not in enums["Empty"]
        fns = {f["name"]: f for f in mod["fns"]}
        if "--no-deps" not in flags:
            assert "_Hidden" not in enums
            assert mods["helper"]["enums"][0]["payloads"] == [{"name": "Moved", "fields": [{"name": "_0", "ty": "int"}]}]
            assert fns["wrapped"]["ret"] == wrapped["return_type"]
        assert fns["Box.value"]["type_params"] == fns["Tag.present"]["type_params"] == ["T"]
        assert fns["Box.other"]["type_params"] == ["X", "U"]
        assert fns["echo"]["params"][0]["ty"] == fns["echo"]["ret"] == "Tag<Box<byte>>"


def full_ownership(query, name, sig):
    # The full view and the original short reply have separate cache entries.
    command = ("ownership", name)
    full = same(query, (*command, "--full"))
    brief = same(query, command)
    row, = same(query, ("cost", "--fn", name))["functions"]
    assert row.pop("kind") == "fn"
    assert full == {**brief, **row, "sig": sig}, full
    assert query((*command, "--full")) == full and query(command) == brief
    return full


def check_cost(qq, cwd):
    main, helper = cwd / "main.qq", cwd / "helper.qq"
    header = ("import helper as h\npeek() uint: h.Box{7}.peek()\n"
              "id<T>(x T) T: x\nunused<T>(x T) T: x\n")
    main.write_text(header + "main() { assert(id<uint>(id<byte>(4) as uint)==4); assert(peek()==7) }\n")
    with session(qq, cwd, main.name) as query:
        for expr in ("n", "n/2", "oops()", "pad byte[64]; n + (pad[0] as uint)"):
            helper.write_text(f"struct Box: n uint\nBox.peek() uint {{ {expr} }}\n")
            cmd = "cost --fn helper.Box.peek"
            result = same(query, cmd, "cost", cmd)
            if expr == "oops()":
                assert result["errors"]
                continue
            assert result["ok"], result
            row, = result["functions"]
            assert row["name"] == "helper.Box.peek"
            full_ownership(query, "helper.Box.peek", "Box.peek() uint")
            assert row["inferred_effects"] == (["div"] if expr == "n/2" else [])
            if expr == "n":
                frame = row["frame_est_bytes"]
            elif expr.startswith("pad"):
                assert row["frame_est_bytes"] > frame
            costs = query("cost")["functions"]
            assert row not in costs
            # A body-only effect change must reach the unchanged caller, including its revert.
            caller = next(r for r in costs if r["name"] == "main.peek")
            assert caller["inferred_effects"] == row["inferred_effects"]
            ids = [r for r in costs if r["name"].startswith("main.id<")]
            assert len(ids) == 2 and same(query, "cost --fn id")["functions"] == ids
        assert same(query, "cost --fn unused")["functions"] == []
        assert "ambiguous" in same(query, "cost --fn peek")["err"]
        assert same(query, "cost --fn missing")["query"] == "missing"
        # Inferring the outer call specializes the inner one first. Deleting both empties the report.
        for body, count in (("{ assert(id(id<byte>(4) as uint)==4); assert(peek()==7) }", 2), ("{}", 0)):
            main.write_text(header + "main() " + body + "\n")
            assert len(same(query, "cost --fn id")["functions"]) == count
        # A void callback can settle on the first pass or after the generic caller.
        for work in (": ping()", "{ ping(); return }"):
            main.write_text(header + "ping() {}\nwork() " + work + "\nmain() { _=id(work); _=id(1) }\n")
            assert len(same(query, "cost --fn id")["functions"]) == 2
        # A generic close method created during cleanup needs a queryable ownership row.
        cleanup = (header + "struct Cleanup<T>: item T\nCleanup<T>.close(): _=item\n"
                   "main(): g=Cleanup<uint>{1}\n")
        main.write_text(cleanup)
        assert same(query, "cost --fn main.Cleanup<uint>.close")["ok"]
        assert same(query, "ownership main.Cleanup<uint>.close --full")["ok"]
        # Cloned lambdas must track edits at their source locations, including nested clones.
        wrapped = (header + "apply(f Fn() uint) uint: f()\nwrap<T>(x T) uint:\n"
                   " a=apply(|| 1)\n b=apply(|| apply(|| 2))\n a+b\n"
                   "main() { _=wrap(1); _=wrap(true) }\n")
        for code in (wrapped, "\n"+wrapped, wrapped.replace("||", "  ||"), wrapped):
            main.write_text(code)
            assert same(query, "cost", "c")["ok"]
        for bad in ("cost --fn", "cost --fn peek extra", "cost peek"):
            assert not query(bad)["ok"], bad
    hint = subprocess.check_output([qq, "cost", "--fn", "unused", main.name], cwd=cwd, timeout=10,
                                   env=dict(os.environ, QQ_STD=str(ROOT / "std")))
    assert b"no checked specializations for unused" in hint and b"caller" in hint, hint


def check_specializations(qq, cwd):
    main, helper = cwd / "main.qq", cwd / "helper.qq"
    box = "struct Box<T>: t T\nBox.get() T: t\n"
    helper.write_text(box + "struct Other: n uint\n")
    source = """import helper as h
struct Item: n uint
Item.close(): n=0
id<T>(x T) T: x
main():
 item=id(Item{1})
 box=h.Box<uint>{2}
 assert(id(box.get())==2)
 pair=id((1,true))
 assert(id("qq")=="qq")
"""
    main.write_text(source)
    with session(qq, cwd, main.name) as query:
        owner = "main.id<Item>"
        row = full_ownership(query, owner, "id<T>(x T) T")
        assert row["return_type"] == "Item" and row["return_owning"] and row["takes_ownership"] == ["x"]
        assert full_ownership(query, "main.id<str>", "id<T>(x T) T")["return_from"] == ["x"]
        scalar = full_ownership(query, "main.id<uint>", "id<T>(x T) T")
        assert scalar["return_type"] == "uint" and not scalar["return_owning"] and "takes_ownership" not in scalar
        getter = full_ownership(query, "h.Box<uint>.get", "Box.get() T")
        assert getter["name"] == "helper.Box<uint>.get"
        assert query(("ownership", getter["name"], "--full")) == getter
        pair = "main.id<(uint, bool)>"
        assert full_ownership(query, pair, row["sig"])["name"] == pair
        for cmd in ("ownership", "cost --fn"):
            for bad in ("main.id<bool>", "id<uint>", "main.id<uint"):
                assert same(query, f"{cmd} {bad}")["query"] == bad
            assert not query(f"{cmd} {pair} extra")["ok"]
        # Renaming an imported type can change the spelling of existing labels.
        helper.write_text(box + "struct Item: n uint\n")
        main.write_text(source + " other=id(h.Item{1})\n nested=id(h.Box<h.Item>{h.Item{2}})\n")
        for cmd in ("ownership", "cost --fn"):
            assert same(query, f"{cmd} {owner}")["query"] == owner
        names = {r["name"] for r in query("cost --fn id")["functions"]}
        assert {"main.id<main.Item>", "main.id<helper.Item>", "main.id<Box<helper.Item>>"} <= names
        assert full_ownership(query, "main.id<main.Item>", row["sig"]) == {**row, "name": "main.id<main.Item>"}
        for name in ("main.id<helper.Item>", "main.id<Box<helper.Item>>"):
            other = full_ownership(query, name, row["sig"])
            assert not other["return_owning"] and "takes_ownership" not in other
        main.write_text(source)
        helper.write_text(box + "struct Other: n uint\n")
        assert full_ownership(query, owner, row["sig"]) == row


def check(qq, cwd):
    main = cwd / "main.qq"
    dep = cwd / "helper.qq"
    mf = cwd / "qq.toml"
    # An earlier revision can need local or pending cleanup at the same function ID.
    leaf = "struct Leaf: n uint\nLeaf.close() uses io: print_u(n)\n"
    pending = "g(x Leaf,k uint) Leaf: x\nh() uint!err: 3\n"
    with session(qq, cwd, main.name) as query:
        for body in ("f() uses io: x=Leaf{1}", "f() Leaf: Leaf{1}",
                     pending + "f() Leaf!err uses io: g(Leaf{1},h()?)", pending + "f() Leaf: Leaf{1}"):
            main.write_text(leaf + body + "\n")
            assert same(query, "c", "safety", "cost")["ok"]
        # Two passes diagnose each write once, even when an edit reuses expression IDs.
        for qualifier in ("const ", "", "const "):
            main.write_text(f"f(s {qualifier}[]uint):\n s[0]++\n s[1]=2\n")
            result = same(query, "c")
            assert result["ok"] == (not qualifier)
            if qualifier:
                assert [(d["code"], d["line"]) for d in result["errors"]] == [("E114", 2), ("E114", 3)]
    names = ("bytes.Reader.take", "str.buf_with_cap", "gzip_enc.Encoder.write")
    with session(qq, ROOT, "std/csv.qq", *(f"std/{n.split('.')[0]}.qq" for n in names)) as query:
        row = same(query, "ownership Reader.next_row")
        assert row["may_store"] == [{"into": "out", "from": ["self"]}] and not row["return_from"]
        for name in names:
            sig = same(query, "find " + name)["out"][0]["sig"]
            info = full_ownership(query, name, sig)
            if name.endswith("take"):
                assert info["return_field"] == "src" and info["scalar_only"] == ["self"]
            elif name.endswith("cap"):
                assert info["return_owning"] and info["alloc_sites"] == 1
            else:
                assert "alloc" in info["inferred_effects"] and info["alloc_sites"] == 0
    # The last return edit invalidates the checked result without changing AST counts.
    # Rechecking the unchanged import must restore the iterator and its temporary receiver.
    dep.write_text('fresh(b bool) ?str.Buf uses alloc:\n n=0\n'
                   ' for line in str.lines(str.repeat("x",2).as_str()): n+=line.len\n'
                   ' if b: str.buf_with_cap(n) else: none\n')
    with session(qq, cwd, main.name) as query:
        header = ("import helper\nstruct View: src str, n uint\n"
                  "wrap(x str,b bool) ?View: if b: View{x,0} else: none\n"
                  "dup(a *mem.Arena,s str) ?str uses alloc: a.dup(s)\n"
                  "alias<T>(x T) T: x\nView.pick(other str,b bool) str:\n n++\n ")
        for expr, sources in (("src", ["self"]), ("if b: src else: other", ["self", "other"]), ('"literal"', []), ("other", ["other"])):
            main.write_text(header + expr + "\n")
            pick = same(query, "c", "ownership View.pick")
            field = {"return_field": "src"} if expr == "src" else {}
            assert pick == {"ok": True, "name": "main.View.pick", "params": ["self", "other", "b"],
                            "return_owning": False, "return_from": sources, "arena_from": [], "may_mutate": ["self"],
                            "scalar_only": ["self"], **field}
        refs = same(query, "refs str.repeat")["out"]
        assert any(r["file"].endswith("helper.qq") and r["line"] == 3 for r in refs)
        assert query("ownership View.pick") == pick
        assert same(query, "ownership wrap")["return_from"] == ["x"]
        assert same(query, "ownership helper.fresh")["return_owning"]
        assert same(query, "ownership mem.Arena.dup")["arena_from"] == ["self"]
        assert "generic" in same(query, "ownership alias")["err"]
        assert "generic" in same(query, "ownership alias --full")["err"]
        assert not query("ownership View.pick --full extra")["ok"]
        assert not same(query, "ownership unknown")["ok"]
        main.write_text(header.replace("n++", "src=other") + "src\n")
        replaced = same(query, "ownership View.pick")
        assert replaced["may_mutate"] == ["self"] and "scalar_only" not in replaced and "return_field" not in replaced
        assert replaced["may_store"] == [{"into": "self", "from": ["other"]}]
        main.write_text(header + "src\n")
        assert "may_store" not in same(query, "ownership View.pick")
        main.write_text(
            "struct View: src str\n"
            "View.set(s str): src=s\n"
            "store(dst *View,a,b str,flag bool):\n"
            " if flag: dst.set(b)\n"
            " else: dst.src=a\n"
            "swap(a,b *View):\n s=a.src\n a.src=b.src\n b.src=s\n"
            "owned(pool *mem.Arena,dst *View,s str) uses alloc:\n"
            " if v=pool.dup(s): dst.src=v\n"
            "copy(dst *str.Buf,s str) uses alloc: dst.push(s)\n")
        assert same(query, "ownership store")["may_store"] == [{"into": "dst", "from": ["a", "b"]}]
        assert same(query, "ownership swap")["may_store"] == [
            {"into": "a", "from": ["b"]}, {"into": "b", "from": ["a"]}]
        assert same(query, "ownership main.swap")["may_store"] == [
            {"into": "a", "from": ["b"]}, {"into": "b", "from": ["a"]}]
        assert same(query, "ownership owned")["may_store"] == [
            {"into": "dst", "from": ["pool"], "arena_from": ["pool"]}]
        copied = same(query, "ownership copy")
        assert copied["ok"] and "may_store" not in copied, copied
        main.write_text(leaf + "Leaf.take(a Leaf,view const *Leaf,b ?Leaf) Leaf uses io: a\n")
        assert same(query, "ownership Leaf.take")["takes_ownership"] == ["a", "b"]
        main.write_text(leaf + "struct Wrap<T>: value T\n"
                        "take(a Wrap<Leaf>,b Wrap<uint>,p *Leaf,view []Leaf) uses io: _=b.value\n")
        assert same(query, "ownership take")["takes_ownership"] == ["a"]
        # Checking appends default arguments. The signature preserves what the caller wrote.
        main.write_text("band(n uint,lo uint=1,hi uint=100) bool: lo<=n<=hi\n"
                        "edge(n uint=5) uint: n+1\n"
                        "pkg worker(n uint) uint req band(n,hi=edge()) ens band(ret): n\n")
        sig = "pkg worker(n) uint req band(n, hi=edge()) ens band(ret)"
        sigs = same(query, "s")
        assert sig in sigs["out"]
        full_ownership(query, "worker", sig)
        assert query("s") == sigs
        main.write_text("give(b str.Buf,ok bool) str.Buf!empty uses alloc:\n if !ok: fail empty\n b\n")
        info = same(query, "ownership give --full")
        assert info["takes_ownership"] == info["return_from"] == ["b"] and info["return_owning"]
        for kind in ("str", "bytes", "*uint", "const []byte"):
            main.write_text(
                f"struct Cell: v {kind}\n"
                "struct Pair: x,y *Cell\n"
                "Pair.copy(): x.v=y.v\n"
                "transfer(a,b *Cell):\n p=Pair{y=a x=b}\n p.copy()\n"
                f"pick(a,b *Cell) {kind}: Pair{{a b}}.x.v\n")
            transfer = same(query, "ownership transfer")
            assert transfer["may_mutate"] == ["b"]
            assert transfer["may_store"] == [{"into": "b", "from": ["a"]}]
            assert same(query, "ownership pick")["return_from"] == ["a"]
        for body in ("Writer{c s dst=&out}.copy()", "w=Writer{c s dst=&out}\n w.copy()",
                     "p=&out\n w=Writer{dst=p src=s other=c}\n w.copy()"):
            main.write_text("struct Cell: text str\nstruct Writer: other,src,dst *Cell\n"
                            "Writer.copy(): dst.text=src.text\n"
                            f"view(c,s *Cell) Cell:\n out=Cell{{}}\n {body}\n out\n")
            view = same(query, "ownership view")
            assert view["return_from"] == ["s"] and not view["may_mutate"] and "may_store" not in view
        # An invalid caller must not leave the pre-cleanup summary cached.
        main.write_text("struct Guard: buf *str.Buf\nGuard.close() uses alloc: buf.close()\n"
                        "target(p *str.Buf) uses alloc: g=Guard{p}\n"
                        'bad() uses alloc:\n b=str.repeat("x",1)\n s=b.as_str()\n b.reserve(4096)\n _=s.len\n')
        row = same(query, "ownership target --full")
        assert row["ownership_errors"] == 1 and row["may_mutate"] == ["p"]
        assert same(query, "c")["errors"][0]["code"] == "E130"
        main.write_text(header + "missing()\n")
        assert same(query, "ownership View.pick")["errors"]
        args = ",".join(f"s{i}" for i in range(63))
        main.write_text(f"wide({args} str) str: s62\n")
        assert same(query, "ownership wide")["return_from"] == ["s62"]
        main.write_text(f"struct View: src str\nwide({args.rsplit(',', 1)[0]} str,dst *View): dst.src=s61\n")
        assert same(query, "ownership wide")["may_store"] == [{"into": "dst", "from": ["s61"]}]
        main.write_text(leaf + f"wide({args.rsplit(',', 1)[0]} str,last Leaf) Leaf: last\n")
        assert same(query, "ownership wide")["takes_ownership"] == ["last"]
        main.write_text(f"wide({args},s63 str) str: s63\n")
        assert "at most 63" in same(query, "ownership wide")["err"]
    # Switch between materialized defaults and the source call, including an invalid revision.
    defaults = "plus(x uint=3) uint: x+1\n"
    with session(qq, cwd, main.name) as query:
        valid, invalid = {}, {}
        for op in ("cost", "c", "safety"):
            main.write_text(defaults + "main(): assert(plus()==4)\n")
            same(query, op, "s", "x main", "c", "safety", "cost", "x plus", expected=valid)
            main.write_text(defaults + "main(): missing(plus())\n")
            assert not same(query, op, "x main", "c", "safety", "cost", expected=invalid)["ok"]
    # Reverse calls and default arguments belong to a single checked revision.
    with session(qq, cwd, main.name) as query:
        main.write_text(defaults + 'main(): assert(plus()==4)\ntest "check": main()\n')
        result = same(query, "impact plus", "x main", "safety", "cost", "impact plus --tests")
        assert [x["name"] for x in result["out"]] == ["check"]
        assert same(query, "impact plus --count")["out"] == 2
        assert same(query, "impact plus --count --tests", "impact plus --tests --count")["out"] == 1
        assert same(query, "impact main --count --tests")["out"] == 1
        assert not same(query, "impact unknown")["ok"]
        for bad in ("impact", "impact plus --bad", "refs", "refs --count", "refs plus --tests"):
            assert not query(bad)["ok"]
        assert same(query, "refs plus", "refs plus --count")["out"] == 1
        main.write_text(defaults + "main(): missing(plus())\n")
        assert not same(query, "c", "impact plus")["ok"]
        assert same(query, "refs plus")["out"][0]["src"] == "main(): missing(plus())"
        main.write_text(defaults + "main(): assert(true)\n")
        assert same(query, "cost", "impact plus --count", "refs plus --count")["out"] == 0
        assert same(query, "impact plus --tests --count")["out"] == 0
        assert same(query, "refs plus")["out"] == []
    # A late edit may change a call target while keeping the same module count.
    leaf_path = cwd / "leaf.qq"
    main.write_text("main(): assert(helper.value()>0)\n")
    dep.write_text("value() uint: leaf.pick()\n")
    with session(qq, cwd, main.name) as query:
        for ret in ("left()", "oops()", "both()", "left()"):
            leaf_path.write_text(f"left() uint: 1\nboth() uint: 2\npick() uint: {ret}\n")
            assert same(query, "x leaf.pick", "c", "cost", "safety")["ok"] == (ret != "oops()")
            if ret != "oops()":
                uses = same(query, "impact leaf.left --count")["out"]
                assert uses == (3 if ret == "left()" else 0)
        dep.write_text("value() uint: 1\n")
        assert not same(query, "c", "impact leaf.left")["ok"]
        dep.write_text("value() uint: leaf.pick()\n")
        assert same(query, "x leaf.pick", "c", "impact leaf.left --count")["out"] == 3
        # The only dependency on the peer is now the range filter.
        main.write_text('test "filtered":\n for i in 1..=3 if i==leaf.pick(): assert(i==1)\n')
        assert same(query, "refs leaf.pick --count")["out"] == 1
        hit, = same(query, "impact leaf.pick --tests")["out"]
        assert (hit["name"], hit["depth"]) == ("filtered", 1)
        result = subprocess.check_output([qq, "map", "--json", main.name], cwd=cwd,
                                         env=dict(os.environ, QQ_STD=str(ROOT / "std")), timeout=10)
        assert "leaf" in json.loads(result)["mods"][0]["e"]
        # Only the imported callback body changes. The caller and signature stay fixed.
        main.write_text("import std/str\nimport helper\nstruct Handler: cb fn(*str.Buf)\n"
                        "run(p *str.Buf) uint uses alloc:\n cb=helper.touch\n d=cb\n"
                        " h=Handler{d}\n other=h\n other.cb(p)\n p.len\n")
        for closes in (False, True, False):
            body = "p.close()" if closes else 'p.push("x")'
            dep.write_text(f"import std/str\ntouch(p *str.Buf) uses alloc: {body}\n")
            result = same(query, "c")
            assert result["ok"] == (not closes), result
            if closes:
                assert [(d["code"], d["line"]) for d in result["errors"]] == [("E123", 10)]
    leaf_path.unlink()
    dep.unlink()
    original = "answer(n uint=42) uint: n\nmain(): assert(answer()==42)\n"
    main.write_text(original)
    with session(qq, cwd, "main.qq") as query:
        context = same(query, "s", "x answer", "c", "s", "x answer", "x main -b 4",
                       "x answer --bytes 128", "x answer")["out"]
        head, refs = context.split("// refs (1)\n")
        assert refs.startswith("main.qq:2 (main): ")
        for budget in (len(head.encode()) + 4, len(context.encode()) - 1):
            assert same(query, f"x answer -b {budget}")["out"] == head + "...\n"
        assert same(query, f"x answer -b {len(context.encode())}")["out"] == context
        assert "// callees (1)\nanswer(" in same(query, "x main")["out"]
        for line in ("x", "x absent", "", "x main -b 3", "x main -b -8", "c x", "s -b 40", "m"):
            assert not query(line)["ok"], line
        assert query("c")["ok"]
        for bad, code in (("18446744073709551616", "E002"), ("1e9999", "E002"),
                          ("0x1_0000_0000_0000_0000", "E002"), ("0b2", "E002"),
                          ("0o2" + "0" * 21, "E002"), ("0b1" + "0" * 64, "E002"),
                          ('"unterminated', "E003"), ("'é'", "E004"), ("$", "E006"), (r'"\z"', "E007")):
            main.write_text("main():\n _=" + bad + "\n")
            diag = same(query, "c")["errors"][0]
            assert (diag["code"], diag["file"], diag["line"], diag["col"]) == (code, "main.qq", 2, 4), diag
        main.write_text('main() uses alloc:\n use x=f"v={  nope }"\n')
        diag = same(query, "c")["errors"][0]
        assert (diag["line"], diag["col"]) == (2, 15), diag
        main.write_text("main():\n _=18446744073709551615\n _=0xffffffffffffffff\n _=1.7976931348623157e308\n")
        assert same(query, "c")["ok"]
        main.write_bytes(b"// \xff\nmain(): _=1\n")
        assert not same(query, "c")["ok"]
        # A newly added peer matters only when the name is free in this file.
        main.write_text("get(helper str) uint: helper.len\n")
        assert same(query, "c")["ok"]
        dep.write_text("value() uint: broken\n")
        assert same(query, "c")["ok"]
        main.write_text("get(x ?str) uint: if helper=x: helper.len else: helper.value()\n")
        assert not same(query, "c")["ok"]
        dep.write_text("value() uint: 3\n")
        assert same(query, "c")["ok"]
        dep.unlink()
        assert not same(query, "c")["ok"]
        main.write_text("answer(n uint=1) uint: n\nmain(): assert(helper.value()==answer())\n")
        assert not same(query, "c")["ok"]
        dep.write_text("value() uint: 1\n")
        assert same(query, "c")["ok"]
        # Drop the last implicit dependency immediately after a successful cached check.
        dep.unlink()
        assert not same(query, "c")["ok"]
        dep.write_text("value() uint: 1\n")
        assert same(query, "x helper.value", "c")["ok"]
        saved = dep.stat()
        dep.write_text("value() uint: x\n")
        os.utime(dep, ns=(saved.st_atime_ns, saved.st_mtime_ns))
        assert not same(query, "x helper.value", "s", "c", "x main", "c",
                        "s", "x helper.value", "c")["ok"]
        dep.write_text("value(\n")
        assert not same(query, "c")["ok"]
        same(query, "s")
        dep.unlink()
        assert not same(query, "c")["ok"]
        dep.write_text("value() uint: 2\n")
        assert same(query, "x helper.value", "c")["ok"]
        dep.unlink()
        dep.symlink_to(main)
        assert not same(query, "c")["ok"]
        dep.unlink()
        main.write_text(original)
        assert same(query, "c")["ok"]
        main.rename(dep)
        assert not same(query, "c")["ok"]
        main.symlink_to(dep)
        assert not same(query, "c")["ok"]
        main.unlink()
        dep.rename(main)
        assert same(query, "s", "c")["ok"]
    dep.write_text("value() uint: 4\n")
    with session(qq, cwd, "main.qq", "helper.qq") as query:
        same(query, "c", "s", "x value", "x main -b 256")
    with session(qq, cwd) as query:
        assert not query("c")["ok"]
        mf.write_text('entry="main.qq"\n')
        same(query, "c", "s", "x answer")
        mf.write_text('entry="helper.qq"\n')
        same(query, "s", "c", "x value")
        mf.write_text('entry="../other.qq"\n')
        assert not query("c")["ok"]
        mf.write_text('entry="main.qq"\n')
        assert same(query, "c")["ok"]
    stream = b"c\r\n\xff\n" + b" " * 4095 + b"c\n" + b"x" * 10000 + b"\nc"
    batch = subprocess.run([qq, "serve", "main.qq"], cwd=cwd, input=stream, capture_output=True, timeout=15)
    assert batch.returncode == 0 and not batch.stderr, batch.stderr[:500]
    assert [json.loads(line)["ok"] for line in batch.stdout.splitlines()] == [True, False, True, False, True]


def check_incremental_adversarial(qq, cwd):
    """Adversarial stale-cache torture suite (a)-(k) verifying byte-identical JSON vs fresh qq."""
    main = cwd / "main.qq"
    dep = cwd / "dep.qq"

    base_dep = """import io
import str
import vec

mut _g = 0
struct UnusedTag: a, b uint
struct Res: n uint
Res.close(): _ = n
struct IoRes: n uint
IoRes.close() uses io: io.println("close")
struct Holder: s str, t str, n uint
Holder.bump(): n++
Holder.pick() str: s

foo(x uint) uint: x + 1
touch_res(r *Res): _ = r.n
_priv_eff(x uint) uint: x + 1
pub_eff(x uint) uint: x + 1
same_eff_caller(x uint) uint: _priv_eff(x)
same_res_caller():
 r = Res{1}
 touch_res(&r)
 r.close()
same_hold_caller() uint:
 h = Holder{"hi", "lo", 1}
 v = h.s
 h.bump()
 v.len
same_pick_caller() uint:
 h = Holder{"hi", "lo", 1}
 v = h.pick()
 h.bump()
 v.len
inf_fn(x uint): x + 1
same_inf_caller() uint: inf_fn(1) + 2
inf_err(ok bool):
 if !ok: fail bad
same_err_caller() uint!bad:
 inf_err(false)?
 0
dep_worker(x uint) uint: x + 10
dep_trust(x uint) uint:
 trust { _ = x }
 x + 1
dep_alloc(x uint) uint uses alloc:
 use v = vec.new<uint>()
 v.push(x)
 v.len
"""

    base_main = """import dep
import str
import vec

struct Box: v str, n uint
Box.close(): _ = n

main_eff_caller(x uint) uint: dep.pub_eff(x)
main_res_caller():
 r = dep.Res{1}
 dep.touch_res(&r)
 r.close()
main_hold_caller() uint:
 h = dep.Holder{"hi", "lo", 1}
 v = h.s
 h.bump()
 v.len
main_pick_caller() uint:
 h = dep.Holder{"hi", "lo", 1}
 v = h.pick()
 h.bump()
 v.len
main_inf_caller() uint: dep.inf_fn(1) + 2
main_err_caller() uint!bad:
 dep.inf_err(false)?
 0

borrow_ok(a *uint, b *uint) uint:
 *a + *b

own_target(x uint) uint:
 y = x + 1
 y

root_worker(x uint) uint:
 x + 2

root_trust(x uint) uint:
 trust { _ = x }
 x + 3

root_alloc(x uint) uint uses alloc:
 use v = vec.new<uint>()
 v.push(x)
 v.len

main():
 _ = root_worker(1) + dep.dep_worker(2)
"""
    dep.write_text(base_dep)
    main.write_text(base_main)

    with session(qq, cwd, "main.qq") as query:
        baseline = {}
        assert same(query, "c", "s", "safety", "cost", "refs dep.foo", "impact dep.foo", expected=baseline)["ok"]

        def restore(target, *extra):
            # Restore the exact starting pair and replay the warm requests against its cold answers.
            target.write_text(base_main if target == main else base_dep)
            assert same(query, "c", *extra, expected=baseline)["ok"]

        # (a) Valid -> syntax error -> fixed valid (root AND dep)
        for target, base_src in ((main, base_main), (dep, base_dep)):
            target.write_text(base_src.replace("x + 2" if target == main else "x + 10", "x + ("))
            assert not same(query, "c")["ok"]
            restore(target)

        # (b) Valid -> type error (E116 / E105) -> fixed valid (root AND dep)
        main.write_text(base_main.replace("x + 2", '"bad"'))
        err = same(query, "c", "ownership root_worker", "impact dep.foo", "cost", "safety", "c", "c")
        assert not err["ok"] and err["errors"][0]["code"] == "E116"
        restore(main)
        dep.write_text(base_dep.replace("x + 10", '"bad"'))
        assert same(query, "c")["errors"][0]["code"] == "E116"
        restore(dep)

        # (c) Valid -> ownership/borrow errors (E122, E123, E130, E132) -> fixed valid
        # Return-local-ref E122 via a helper that already returns str
        e122_main = base_main + "\nret_view(s str) str:\n s\n"
        main.write_text(e122_main)
        repaired = {}
        assert same(query, "c", expected=repaired)["ok"]
        main.write_text(e122_main.replace("ret_view(s str) str:\n s",
                                          "ret_view(s str) str:\n b byte[4]\n b[..] as str"))
        err = same(query, "c")
        assert not err["ok"] and any(e["code"] == "E122" for e in err["errors"]), err
        main.write_text(e122_main)
        assert same(query, "c", expected=repaired)["ok"]
        # E123: use-after-close / double-close
        main.write_text(e122_main.replace("own_target(x uint) uint:\n y = x + 1\n y",
                                          "own_target(x uint) uint:\n b = Box{\"a\", x}\n b.close()\n b.close()\n x"))
        err = same(query, "c")
        assert not err["ok"] and any(e["code"] == "E123" for e in err["errors"]), err
        main.write_text(e122_main)
        assert same(query, "c", expected=repaired)["ok"]
        # E130: mutate owner while view borrowed
        main.write_text(e122_main.replace("use v = vec.new<uint>()\n v.push(x)\n v.len",
                                          "use b = str.buf_from(\"a\")\n s = b.as_str()\n b.push(\"c\")\n s.len + x"))
        err = same(query, "c")
        assert not err["ok"] and any(e["code"] == "E130" for e in err["errors"]), err
        main.write_text(e122_main)
        assert same(query, "c", expected=repaired)["ok"]
        # E132: aliasing mutable borrows in same call
        main.write_text(e122_main.replace("own_target(x uint) uint:\n y = x + 1\n y",
                                          "own_target(x uint) uint:\n n = x\n borrow_ok(&n, &n)"))
        err = same(query, "c")
        assert not err["ok"] and any(e["code"] == "E132" for e in err["errors"]), err
        restore(main)

        # (d) Private/dep helper adds io, alloc, mem, state effect -> breaks pure caller in SAME & IMPORTING file
        effect_bodies = (
            ("io", 'io.println("hi")\n x + 1'),
            ("alloc", 'use b = str.buf_new()\n b.push("x")\n x + b.len'),
            ("mem", 'n = x\n p = &n\n p[0]'),
            ("state", '_g = x\n x + 1'),
        )
        for eff_name, body in effect_bodies:
            # Same-file private helper
            dep.write_text(base_dep.replace("_priv_eff(x uint) uint: x + 1", f"_priv_eff(x uint) uint:\n {body}"))
            err = same(query, "c")
            assert not err["ok"] and any(e["code"] == "E105" for e in err["errors"]), (eff_name, "same", err)
            restore(dep)
            # Importing-file caller
            dep.write_text(base_dep.replace("pub_eff(x uint) uint: x + 1", f"pub_eff(x uint) uint:\n {body}"))
            err = same(query, "c")
            assert not err["ok"] and any(e["code"] == "E105" for e in err["errors"]), (eff_name, "import", err)
            restore(dep)

        # (e) Helper starts closing parameter OR mutating non-scalar receiver field -> breaks SAME & IMPORTING callers
        dep.write_text(base_dep.replace("touch_res(r *Res): _ = r.n", "touch_res(r *Res): r.close()"))
        err = same(query, "c")
        assert not err["ok"] and len(err["errors"]) >= 2 and all(e["code"] == "E123" for e in err["errors"]), err
        restore(dep)

        dep.write_text(base_dep.replace("Holder.bump(): n++", 'Holder.bump(): s = "mut"'))
        err = same(query, "c")
        assert not err["ok"] and len(err["errors"]) >= 2 and any(e["code"] == "E130" for e in err["errors"]), err
        restore(dep)

        # (k1) return_field changes from s to conditional s/t -> loses return_field & breaks callers
        dep.write_text(base_dep.replace("Holder.pick() str: s", "Holder.pick() str: if n == 0: s else: t"))
        err = same(query, "c")
        assert not err["ok"] and len(err["errors"]) >= 2 and any(e["code"] == "E130" for e in err["errors"]), err
        restore(dep)

        # (k2) Implicit drop effect added inside helper body (use IoRes -> close uses io)
        dep.write_text(base_dep.replace("pub_eff(x uint) uint: x + 1", "pub_eff(x uint) uint:\n r = IoRes{x}\n r.n"))
        err = same(query, "c")
        assert not err["ok"] and any(e["code"] == "E105" for e in err["errors"]), err
        restore(dep)

        # (k3) Inferred error tag changes (!bad -> !other) -> breaks catch in SAME & IMPORTING callers
        dep.write_text(base_dep.replace("if !ok: fail bad", "if !ok: fail other"))
        err = same(query, "c")
        assert not err["ok"], err
        restore(dep)

        # (f) Inferred return type changes -> breaks SAME & IMPORTING callers (E116)
        dep.write_text(base_dep.replace("inf_fn(x uint): x + 1", 'inf_fn(x uint): "nope"'))
        err = same(query, "c")
        assert not err["ok"] and len(err["errors"]) >= 2 and any(e["code"] == "E116" for e in err["errors"]), err
        restore(dep)

        # (g) Body edit adds & removes call to dep.foo -> impact & refs update immediately (root AND dep)
        before_imp = same(query, "impact dep.foo", expected=baseline)
        before_ref = same(query, "refs dep.foo", expected=baseline)
        main.write_text(base_main.replace("x + 2", "dep.foo(x) + 2"))
        assert same(query, "c")["ok"]
        after_imp = same(query, "impact dep.foo")
        after_ref = same(query, "refs dep.foo")
        assert after_imp != before_imp and after_ref != before_ref
        assert same(query, "impact dep.foo --count")["out"] == before_imp["out"].__len__() + 2  # root_worker + main
        assert same(query, "refs dep.foo --count")["out"] == before_ref["out"].__len__() + 1
        restore(main, "impact dep.foo", "refs dep.foo")

        dep.write_text(base_dep.replace("x + 10", "foo(x) + 10"))
        assert same(query, "c")["ok"]
        assert same(query, "impact dep.foo") != before_imp and same(query, "refs dep.foo") != before_ref
        restore(dep, "impact dep.foo")

        # (h) Body edit adds trust block (both new trust AND 2nd trust in already-trust fn) -> safety updates
        base_safety = same(query, "safety", expected=baseline)
        main.write_text(base_main.replace("x + 2", "trust { _ = x }\n x + 2"))
        assert same(query, "c")["ok"]
        assert same(query, "safety") != base_safety
        restore(main, "safety")

        main.write_text(base_main.replace("trust { _ = x }\n x + 3", "trust { _ = x }\n trust { _ = x + 1 }\n x + 3"))
        assert same(query, "c")["ok"]
        s2 = same(query, "safety")
        assert s2 != base_safety
        restore(main, "safety")

        # (i) Body edit adds a new generic instantiation (vec.new<dep.UnusedTag>()) -> clean fallback
        main.write_text(base_main.replace("use v = vec.new<uint>()\n v.push(x)\n v.len",
                                          "use v = vec.new<uint>()\n v.push(x)\n use t = vec.new<dep.UnusedTag>()\n t.push(dep.UnusedTag{x, 1})\n v.len + t.len"))
        assert same(query, "c", "cost", "cost --fn root_alloc", "ownership root_alloc --full", "safety")["ok"]
        restore(main)

        # (j) Chained edits across root & dep with line shifts; verify ALL query types after each step
        queries = ("s", "x root_worker", "x dep.dep_worker", "refs dep.dep_worker",
                   "impact dep.dep_worker", "ownership root_worker", "ownership root_worker --full",
                   "ownership dep.dep_worker --full", "cost", "cost --fn root_worker", "safety")
        e1 = base_main.replace("x + 2", "\n\n x + 20")
        e2 = e1.replace("x + 20", "x + 200")
        d1 = base_dep.replace("x + 10", "\n\n\n x + 100")
        d2 = d1.replace("x + 100", "x + 1000")
        for target, text in ((main, e1), (main, e2), (dep, d1), (dep, d2), (main, base_main)):
            target.write_text(text)
            assert same(query, "c", *queries)["ok"]
        restore(dep, *queries)

    # Keep raw replies byte-identical to a fresh serve process across edits and restores.
    with session(qq, cwd, "main.qq", raw=True) as query:
        original, joined = {}, {}
        same(query, "c", expected=original)
        for target, text, expected in (
            (main, base_main.replace("x + 2", "\n x + 42"), None),
            (main, base_main.replace("x + 2", "dep.foo(x) + 42"), joined),
            (dep, base_dep.replace("x + 10", "\n x + 77"), None),
            (dep, base_dep, joined),
            (main, base_main, original),
        ):
            target.write_text(text)
            same(query, "c", "s", "x root_worker", "x dep.dep_worker", "refs dep.foo",
                 "impact dep.foo", "ownership root_worker", "ownership root_worker --full",
                 "cost", "cost --fn dep.dep_worker", "safety", expected=expected)

        # A late generic destructor must preserve summaries for later editor checks.
        generic = ("struct Cleanup<T>: item T\nCleanup<T>.close(): _=item\n"
                   "pass_text(s str) str: s\ntext() str:\n b byte[4]\n _=b[..] as str\n ")
        tail = "\nmain():\n g=Cleanup<uint>{1}\n _=g.item\n"
        for value in ('"ok"', 'b[..] as str', '"ok"'):
            main.write_text(generic + f"pass_text({value})" + tail)
            result = json.loads(same(query, "c"))
            if value == '"ok"':
                assert result["ok"]
            else:
                assert [e["code"] for e in result["errors"]] == ["E122"], result


def timings(qq, cwd, n):
    shutil.copytree(ROOT / "selfhost/src", cwd / "selfhost/src")
    entry = cwd / ENTRY
    dep = entry.with_name("pstmt.qq")
    original, source = entry.read_bytes(), dep.read_bytes()
    changed = original.replace(b'"wasm"', b'"wasi"', 1)
    grown = original.replace(b'|| _is_web(t)', b'|| _is_web(t) || _is_x64_win(t)', 1)
    signature = original.replace(b'_is_wasm(t str)', b'_is_wasm(t str, strict bool=false)', 1)
    late = source.replace(b"_parse_body(p, 0", b"_parse_body(p, 1", 1)
    # A valid edit and a stale success both return {"ok":true}. Check what actually changed.
    edits = {"edit": (entry, original, changed, "x main._is_wasm -b 256"),
             "edit body": (entry, original, grown, "impact main._is_x64_win --count"),
             "edit signature": (entry, original, signature, "ownership main._is_wasm --full"),
             "edit dep": (dep, source, late, "x pstmt.parse_block -b 2048")}
    unchanged = ("c", "safety", "cost", "cost --fn str.Buf.as_str", "ownership str.Buf.as_str",
                 "find parse decimal", "impact str.Buf.push --count", "refs str.Buf.push --count",
                 "s", "x main -b 256", "x Pool.alloc_bytes -b 1024", "x main -b 16384")
    cases = [(cmd, cmd, None) for cmd in unchanged]
    with session(qq, cwd, ENTRY) as query:
        # Setup uses the persistent process. Fresh checks are paired inside the timed loop.
        assert query("c")["ok"]
        entry.write_bytes(original.replace(b'"wasm"', b"  1234", 1))
        assert query("c")["errors"][0]["code"] == "E116"
        entry.write_bytes(original)
        baseline = query("c")
        assert baseline["ok"]
        for label, (target, before, after, probe) in edits.items():
            clean = query(probe)
            target.write_bytes(after)
            assert query("c")["ok"]
            result = query(probe)
            assert result["ok"] and result != clean, probe
            target.write_bytes(before)
            assert query("c") == baseline and query(probe) == clean, probe
            edit = target, before, after
            cases.append((label, "c", edit))
            if probe.startswith("x "):
                cases.append((label + " x", probe, edit))

        for cmd, line, edit in cases:
            # Warm the live cache once. Every timed pair checks the fresh answer.
            assert query(line)["ok"]
            live, cold = [], []
            for i in range(n):
                if edit:
                    target, before, after = edit
                    target.write_bytes(before if i % 2 else after)
                out = {}
                # Balance both edit directions against which process runs first.
                first = bool((i // 2 if edit else i) % 2)
                for fresh in (first, not first):
                    start = time.perf_counter_ns()
                    out[fresh] = query(line, fresh)
                    (cold if fresh else live).append(time.perf_counter_ns() - start)
                assert out[True] == out[False] and out[True]["ok"], cmd
            if edit:
                target.write_bytes(before)
            print(json.dumps({"command": cmd, "pairs": n, "live_ns": statistics.median(live),
                              "fresh_ns": statistics.median(cold)}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--bench", action="store_true", help="time paired live and fresh queries with result parity")
    parser.add_argument("--check", action="store_true", help="run the full correctness suite, including with --bench")
    parser.add_argument("-n", type=int, default=9)
    parser.add_argument("-j", "--jobs", type=int, default=min(os.cpu_count() or 1, 8),
                        help="Parallel worker count for correctness checks (default: min(cpu_count, 8))")
    args = parser.parse_args()
    if args.n < 1:
        parser.error("choose at least one pair")
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    qq = args.qq.resolve()
    if args.check or not args.bench:
        # Schedule slowest independent check suites first (LPT).
        checks = (
            check,
            check_incremental_adversarial,
            check_ref_order,
            check_project_changes,
            check_import_targets,
            check_cost,
            check_root_edits,
            check_specializations,
            check_link_targets,
            check_sigs,
        )
        def _run_one(fn):
            with tempfile.TemporaryDirectory() as tmp:
                fn(qq, Path(tmp))
        if args.jobs <= 1:
            for fn in checks:
                _run_one(fn)
        else:
            with ThreadPoolExecutor(max_workers=min(args.jobs, len(checks))) as pool:
                futs = [pool.submit(_run_one, fn) for fn in checks]
                for fut in futs:
                    fut.result()
        print("session checks passed", flush=True)
    if args.bench:
        with tempfile.TemporaryDirectory() as tmp:
            timings(qq, Path(tmp), args.n)


if __name__ == "__main__":
    main()
