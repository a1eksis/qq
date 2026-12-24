"""Exercise commands with the allocation-counting compiler."""
import json
import os
import shutil
from pathlib import Path


def check_impact(run, tmp):
    # Preserve distinct specializations of get<T> and both readers of the same global.
    (tmp / "lib.qq").write_text('leaf(n uint) uint: n + 1\ntest "shared": assert(leaf(1) == 2)\n')
    (tmp / "client.qq").write_text("""import lib as m
leaf(n uint) uint: n
struct A: n uint
A.read() uint: m.leaf(n)
struct B: n uint
B.read() uint: leaf(n)
get<T>(x T) uint: x.read()
cycle(n uint) uint: if n == 0: get(A{1}) else: cycle(n - 1)
test "shared": assert(cycle(1) == 2)
test "other": assert(get(B{1}) == 1)
mut cached = m.leaf(2)
read() uint uses state: cached
test "global": assert(cached == 3)
test "reader": assert(read() == 3)
""")
    assert run("refs", "lib.leaf", "--count", "client.qq", cwd=tmp) == "3\n"
    for cmd in ("sym", "context"):
        err = run(cmd, "missing", "--json", "client.qq", cwd=tmp, code=1)
        assert json.loads(err) == {"ok": False, "err": "not found", "query": "missing"}
    owned = run("ownership", "A.read", "--json", "client.qq", cwd=tmp)
    assert json.loads(owned)["params"] == ["self"]
    full = run("ownership", "A.read", "--full", "--json", "client.qq", cwd=tmp)
    assert json.loads(full)["sig"] == "A.read() uint"
    assert "A.read() uint" in run("ownership", "A.read", "--full", "client.qq", cwd=tmp)
    run("ownership", "A.read", "--full", "--full", "--json", "client.qq", cwd=tmp, code=2)
    for target in ("client.get<A>", "client.get<B>"):
        row = json.loads(run("ownership", target, "--full", "--json", "client.qq", cwd=tmp))
        assert row["name"] == target and row["params"] == ["x"]
    commands = "ownership A.read\nownership A.read --full\n"
    assert run("serve", "client.qq", stdin=commands * 2, cwd=tmp) == (owned + full) * 2
    for name, reason in (("leaf", "ambiguous"), ("get", "generic")):
        err = run("ownership", name, "--json", "client.qq", cwd=tmp, code=1)
        assert reason in json.loads(err)["err"]
    args = ("impact", "lib.leaf", "--json", "client.qq")
    rows = json.loads(run(*args, cwd=tmp))
    assert len(rows) == 8 and [r["depth"] for r in rows] == [1, 1, 2, 2, 2, 3, 3, 4], rows
    assert {r["name"] for r in rows if r["kind"] == "fn"} == {
        "client.A.read", "client.get", "client.cycle", "client.read"}
    tests = json.loads(run(*args, "--tests", cwd=tmp))
    assert tests == [r for r in rows if r["kind"] == "test"]
    assert [(Path(r["file"]).name, r["line"], r["name"]) for r in tests] == [
        ("lib.qq", 2, "shared"), ("client.qq", 13, "global"),
        ("client.qq", 14, "reader"), ("client.qq", 9, "shared")]
    assert run(*args, "--tests", "--count", cwd=tmp) == "4\n"
    err = run("impact", "leaf", "--json", "client.qq", cwd=tmp, code=1)
    assert "ambiguous" in json.loads(err)["err"]
    (tmp / "invalid.qq").write_text("broken() uint: missing()\n")
    err = json.loads(run("impact", "broken", "--json", "invalid.qq", cwd=tmp, code=1))
    assert not err["ok"] and err["errors"][0]["code"] == "E108"
    check_review(run, tmp)


def check_review(run, tmp):
    graph = run("map", "--mermaid", "--no-std", "client.qq", cwd=tmp)
    assert graph == run("map", "--mermaid", "--no-std", "client.qq", cwd=tmp)
    nodes = dict(line.strip()[:-2].split('["', 1) for line in graph.splitlines() if '["' in line)
    edges = {(nodes[a], nodes[b]) for a, b in (line.strip().split(" --> ") for line in graph.splitlines() if " --> " in line)}
    assert {("client.cycle", "client.cycle"), ("client.read", "mut client.cached"), ("mut client.cached", "lib.leaf"),
            ("client.get#60;A#62;", "client.A.read"), ("client.get#60;B#62;", "client.B.read")} <= edges
    err = run("map", "--mermaid", "--json", "client.qq", code=2, cwd=tmp)
    assert json.loads(err)["errors"][0]["code"] == "E001"
    flow = run("view", "--flow", "cycle", "client.qq", cwd=tmp)
    assert flow.startswith("flowchart TD\n") and "cycle · L8 · branch" in flow and " · return" in flow
    run("view", "--flow", "get", "client.qq", code=1, cwd=tmp)
    assert "get · L7" in run("view", "--flow", "client.get<A>", "client.qq", cwd=tmp)
    run("view", "--flow", "cycle", "--diff", "client.qq", code=2, cwd=tmp)
    if not shutil.which("git"):
        return
    # CR inside a raw string is data. Outside the literal CRLF is just a line ending.
    before, after = tmp / "old file.qq", tmp / "-new.qq"
    src = b'message() str: r"head\ntail"\n'
    before.write_bytes(src)
    after.write_bytes(src.rstrip() + b"\r\n")
    assert not run("view", "--diff", "--", before.name, after.name, cwd=tmp)
    edited = src.replace(b"\n", b"\r\n")
    after.write_bytes(edited)
    for style, ext in (("python", "py"), ("js", "ts"), ("go", "go")):
        diff = run("view", "--style", style, "--diff", "--", before.name, after.name, cwd=tmp)
        assert diff.startswith(f"--- before.{ext}\n+++ after.{ext}\n@@ ") and r"head\r\ntail" in diff, diff
    assert before.read_bytes() == src and after.read_bytes() == edited


def check_cost(run, tmp):
    (tmp / "dep.qq").write_text("leaf() uint { pad byte[64]; pad[0] as uint }\n")
    (tmp / "unit.qq").write_text("""import dep
main() uint: dep.leaf() + dep.leaf()
scratch(n uint) uses alloc:
 for i..n:
  trust { free(realloc(alloc(i + 1), i + 2)) }
wrap() uses alloc: scratch(3)
rec(n uint) uint: if n == 0: 0 else: rec(n - 1)
apply(f fn(uint) uint) uint: (f)(1)
via() uint: apply(rec)
invoke(cb Fn(uint) uint uses alloc) uint uses alloc: cb(1)
closure() uint uses alloc: invoke(|x| { trust { free(alloc(x)) }; x })
id<T>(x T) T: x
test "generic": assert(id<uint>(2) == 2 && id<str>("s") == "s")
test "π\\x00\\t\\xff": assert(true)
""")

    def rows(*files):
        data = json.loads(run("cost", "--json", *files, cwd=tmp))
        assert data["ok"]
        return {r["name"]: r for r in data["functions"]}

    if os.name == "posix":
        literal = r"D:\client.qq"
        (tmp / literal).write_text("import dep\nmain() uint: dep.leaf()\n")
        assert rows(literal)[r"D:\client.main"]["file"] == literal
    unit = rows("unit.qq")
    assert "π\0\tÿ" in unit
    assert "dep.leaf" not in unit and {"unit.id<str>", "unit.id<uint>", "generic"} <= unit.keys()
    leaf = rows("unit.qq", "dep.qq")["dep.leaf"]
    assert rows("--fn", "dep.leaf", "unit.qq") == {"dep.leaf": leaf}
    assert rows("--fn", "id", "unit.qq") == {k: v for k, v in unit.items() if k.startswith("unit.id<")}
    for args in (("--fn",), ("--fn", ""), ("--fn", "id", "--fn", "id")):
        assert not json.loads(run("cost", "--json", "unit.qq", *args, cwd=tmp, code=2))["ok"]
    limit = unit["unit.main"]["stack_est_bytes"]
    assert limit == unit["unit.main"]["frame_est_bytes"] + leaf["frame_est_bytes"]
    run("check", "--stack-limit", str(limit), "unit.qq", cwd=tmp)
    run("check", "--stack-limit", str(limit - 1), "unit.qq", cwd=tmp, code=1)
    assert all(unit["unit." + name]["stack_est_bytes"] is None for name in ("rec", "apply", "via"))
    assert unit["unit.apply"]["has_indirect_call"] and not unit["unit.via"]["has_indirect_call"]
    app = json.loads(run("ownership", "apply", "--full", "--json", "unit.qq", cwd=tmp))
    assert app["stack_est_bytes"] is None and app["has_indirect_call"]
    assert unit["unit.scratch"]["alloc_sites"] == unit["unit.scratch"]["realloc_sites"] == 1
    assert unit["unit.wrap"]["alloc_sites"] == 0 and "alloc" in unit["unit.wrap"]["inferred_effects"]
    callback, = (r for r in unit.values() if r["kind"] == "lambda")
    assert callback["alloc_sites"] == 1 and unit["unit.closure"]["alloc_sites"] == 0
    (tmp / "broken.qq").write_text("f(): missing()\n")
    err = json.loads(run("cost", "--json", "broken.qq", cwd=tmp, code=1))
    assert not err["ok"] and err["errors"][0]["code"] == "E108"


def check_fmt(run, tmp):
    entry = tmp / "limits.qq"
    entry.write_text("""struct Limits: min, max uint
limits(lo, hi uint) Limits: Limits{min = lo, max = hi}
clip(n, min = 2, max = 6) uint { n max= min; n min= max; n }
struct Pair: min, value uint
pair(min, value uint) Pair: Pair{min = value}
edge() uint!bad: 1
tail(s str) str!bad: s[edge()?..]
main():
 p = pair(3,8)
 assert((tail("ab") !bad: "")=="b")
 assert(p.min == 8 && p.value == 0)
 assert(clip(4 min=2 max=3) == clip(4, min=2, max=3))
""")
    canon = run("fmt", entry, cwd=tmp)
    for mode in ("--canon", "--pretty", "--dense"):
        entry.write_text(run("fmt", mode, entry, cwd=tmp))
        run("run", "-t", "interp", entry, cwd=tmp)
        run("fmt", mode, "--check", entry, cwd=tmp)
    assert run("fmt", entry, cwd=tmp) == canon


def check_refactor(run, tmp):
    case = tmp / "refactor"
    case.mkdir()
    source = case / "main.qq"
    original = 'main() uses io { a=3; b=4; print_u((b+a)*2) }\n'
    source.write_text(original)
    run("check", source.name, cwd=case)
    start = len(original[:original.index("b+a")].encode())
    end = start + len("b+a")
    args = ("extract", source.name, str(start), str(end), "calc", "--json")
    preview = json.loads(run("refactor", *args, cwd=case))
    assert preview["ok"] and not preview["written"] and len(preview["edits"]) == 2
    assert source.read_text() == original
    failed = json.loads(run("refactor", "extract", source.name, str(start),
                            str(end + 1), "calc", "--json", cwd=case, code=1))
    assert not failed["ok"] and failed["err"] and source.read_text() == original
    written = json.loads(run("refactor", *args, "--write", cwd=case))
    assert written["ok"] and written["written"] and written["edits"] == preview["edits"]
    run("check", source.name, cwd=case)
    assert run("run", "-t", "interp", source.name, cwd=case) == "14\n"


def check_init(run, tmp):
    base = tmp / "init_json"
    base.mkdir()
    variants = (("--json",), ("--json", "--lib"), ("--lib", "--json"),
                ("--lib",), ("--json", "--lib", "--json"))
    for i, flags in enumerate(variants):
        name = f"sample{i}"
        lib = "--lib" in flags
        args = (*flags, name) if i != 3 else (name, "--lib", "--json")
        row = json.loads(run("init", *args, cwd=base))
        assert row == dict(ok=True, dir=name, lib=lib), row
        project = base / name
        source = project / "src" / ("lib.qq" if lib else "main.qq")
        assert source.is_file() and ("main()" in source.read_text()) != lib
        assert (project / "qq.toml").read_text().count(f'entry = "src/{source.name}"') == 1
        if lib:
            manifest, text = (project / "qq.toml").read_bytes(), source.read_bytes()
            err = json.loads(run("init", name, "--json", "--lib", cwd=base, code=1))
            assert err["ok"] is False and err["err"]
            assert (project / "qq.toml").read_bytes() == manifest and source.read_bytes() == text
    for flags in (("--lib",), ("--lib", "--lib"), ("--lib", "Upper"),
                  ("--lib", 'bad"\n'), ("--bad",), ("one", "two"), ("--lib", "one", "two")):
        before = sorted(base.rglob("*"))
        row = json.loads(run("init", *flags, "--json", cwd=base, code=2))
        assert row["ok"] is False and row["err"] and sorted(base.rglob("*")) == before
    for where in ("blocked", "blocked/src", "blocked/src/main.qq"):
        root = base / ("case" + str(where.count("/")))
        root.mkdir()
        target = root / where
        target.parent.mkdir(parents=True, exist_ok=True)
        if where.endswith("main.qq"):
            target.mkdir()
        else:
            target.write_text("preserve")
        row = json.loads(run("init", "--json", "blocked", cwd=root, code=1))
        assert row["ok"] is False and row["err"]
        assert target.is_dir() if where.endswith("main.qq") else target.read_text() == "preserve"
        assert not (root / "blocked/qq.toml").exists()
    project = base / "preserved"
    (project / "src").mkdir(parents=True)
    source = project / "src/main.qq"
    source.write_text("main(): _=7\n")
    assert json.loads(run("init", "preserved", "--json", cwd=base))["ok"]
    assert source.read_text() == "main(): _=7\n"
