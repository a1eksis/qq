#!/usr/bin/env python3
"""Check the self-hosted CLI's allocation accounting, help exits, and local package paths."""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

if __package__:
    from .cases.composition import _RECORD_STORE
    from .query_session import session
else:
    from cases.composition import _RECORD_STORE
    from query_session import session

ROOT = Path(__file__).resolve().parents[1]
ENTRY = "selfhost/src/main.qq"

PUBLICATION_FAULTS = r"""
static int pkg_test_rename(const char *from, const char *to) {
    static unsigned manifests;
    const char *root = getenv("QQ_TEST_PKG_ROOT"), *fault = getenv("QQ_TEST_PKG_FAULT");
    if (root && fault && !strncmp(to, root, strlen(root)) && to[strlen(root)] == '/') {
        const char *name = to + strlen(root) + 1;
        int lock = !strcmp(name, "qq.lock") && strstr(from, "qq.lock.tmp.");
        int rollback = !strcmp(name, "qq.toml") && ++manifests > 1 && !strcmp(fault, "rollback");
        if (lock || rollback) { errno = EIO; return -1; }
    }
    return rename(from, to);
}
#define rename pkg_test_rename
"""

# Intercept calls made by generated code only. realpath(p,NULL) also returns owned storage.
COUNTERS = r"""
static _Atomic long live;  // serve verifies source files across worker threads.
static void *count_new(void *p) { if (p) ++live; return p; }
static void count_free(void *p) { if (p) --live; free(p); }
static void *count_resize(void *p, size_t n) {
    return p ? realloc(p, n) : count_new(realloc(NULL, n));
}
static char *count_path(const char *p, char *out) {
    return out ? realpath(p, out) : count_new(realpath(p, NULL));
}
#define malloc(n) count_new(malloc(n))
#define realloc count_resize
#define free count_free
#define realpath count_path
#define main driver_main
"""
DRIVER = r"""
#undef main
int main(int argc, char **argv) {
    int status = driver_main(argc, argv);
    fprintf(stderr, "\nlive=%ld\n", live);
    return status;
}
"""


def build(qq, tmp, env):
    source = tmp / "cli.c"
    exe = tmp / "cli"
    subprocess.run([qq, "build", "-t", "c11", "-o", source, ENTRY], cwd=ROOT, env=env, check=True, timeout=60)
    text = source.read_text()
    # Insert after the headers, before any function can allocate.
    marker = "static inline QQ_MALLOC"
    assert marker in text and "int main(" in text
    source.write_text(text.replace(marker, COUNTERS + PUBLICATION_FAULTS + marker, 1) + DRIVER)
    subprocess.run([os.environ.get("CC", "clang"), "-std=c11", "-O0", "-fno-strict-aliasing",
                    "-Wno-incompatible-pointer-types", "-Wno-pointer-sign", "-Wno-parentheses-equality",
                    "-Wno-address-of-packed-member", source, "-lm", "-pthread", "-o", exe], check=True, timeout=180)
    return exe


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


def check(qq, tmp):
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    cli = build(qq, tmp, env)

    def run(*args, code=0, stdin="", cwd=ROOT):
        r = subprocess.run([cli, *args], cwd=cwd, env=env, input=stdin, text=True,
                           stdout=subprocess.DEVNULL if cwd == ROOT else subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        assert r.returncode == code and r.stderr.endswith("\nlive=0\n"), (args, r.returncode, r.stderr[-400:])
        if args[0] == "init" and "--json" in args:
            assert r.stderr == "\nlive=0\n", (args, r.stderr)
        return r.stdout

    check_init(run, tmp)
    check_refactor(run, tmp)
    check_impact(run, tmp)
    # Escapes require decoded storage. Replace multiple pool chunks, drop the import and recover.
    src = 'import lib\nmain(): assert(lib.leaf("a\\n".len)=="a\\n!".len)\n'
    large = src.replace(r"a\n", "x" * 65536 + r"\t")
    entry = tmp / "rev.qq"
    entry.write_text(src)
    with session(cli, tmp, entry.name, expected_stderr=b"\nlive=0\n") as query:
        assert query("c")["ok"]
        for text in (large, src + "\n", "main(): return\n", src, "main(\n", large, src):
            entry.write_text(text)
            assert query("c")["ok"] == (text != "main(\n")
        # A scalar copy preserves the setter destination. Rebinding a pointer invalidates it.
        precise = _RECORD_STORE.replace(" p.set(s)", " n=s.len\n k=n\n _=k\n p.set(s)")
        rebound = precise.replace(" n=s.len", " p.first=b\n n=s.len")
        for text, targets in ((precise, ["a"]), (rebound, ["a", "b"]), (precise, ["a"])):
            entry.write_text(text)
            fresh = query("ownership store", fresh=True)
            assert fresh["may_store"] == [{"into": dst, "from": ["s"]} for dst in targets], fresh
            assert query("ownership store") == query("ownership store") == fresh
            assert query("ownership store --full")["may_store"] == fresh["may_store"]
        entry.write_text(src)
    # Repeated root and imported body-only incremental edits + error/fix + safety fallback must exit live=0.
    inc_dep = tmp / "inc_dep.qq"
    inc_main = tmp / "inc_main.qq"
    dep0 = 'import str\npiece(x uint) str:\n if x == 0: "zero\\n"\n else: "one\\t"\n'
    main0 = 'import inc_dep\nwork(x uint) uint:\n inc_dep.piece(x).len + x\nmain(): assert(work(1) == 5)\n'
    inc_dep.write_text(dep0)
    inc_main.write_text(main0)
    with session(cli, tmp, inc_main.name, expected_stderr=b"\nlive=0\n") as query:
        assert query("c")["ok"]
        for target, text, ok in (
            (inc_main, main0.replace("+ x", "+ x + 1"), True),
            (inc_main, main0.replace("+ x", '+ "bad"'), False),
            (inc_main, main0.replace(" inc_dep.piece(x).len + x", "\n inc_dep.piece(x).len + x + 2"), True),
            (inc_dep, dep0.replace("zero\\n", "z" * 16384 + "\\n"), True),
            (inc_dep, dep0.replace("zero\\n", "changed\\n"), True),
            (inc_main, main0, True),
            (inc_dep, dep0, True),
        ):
            target.write_text(text)
            assert query("c")["ok"] == ok
            if ok:
                assert query("impact inc_dep.piece")["ok"]
                assert query("cost")["ok"]
        assert query("safety")["ok"]
    check_cost(run, tmp)
    files = ("client.qq", "lib.qq", "rev.qq")
    assert run("fmt", *files, cwd=tmp) == "".join(run("fmt", f, cwd=tmp) for f in files)
    check_fmt(run, tmp)
    run("std", "--json")
    run("std", "http", "json", "par")
    run("std", "http", "json", "--json")
    run("find", "Buf.push", "--json")
    run("find", "read line", "parse u64")
    run("find", "shared_lock", "reader_file", "parse_u64", "--json")
    run("find", "--json", code=2)
    hello = "examples/hello.qq"
    for cmd in ("c", "sigs", "m", "map --json --dead", "doc", "v", "safety --json", "x main", "run -t interp"):
        run(*cmd.split(), hello)
    for target in ("aarch64", "x64-linux", "wasm32", "c11"):
        run("build", "-t", target, "-o", tmp / "out", hello)
    requests = ("c\nfind Buf.push\nsafety\ncost --fn main\ncost\ncost --fn missing\ns\n"
                "find parse decimal\nx main\nrefs main\nrefs main --count\nimpact main\nimpact unknown\n")
    # Fill the named reply cache and exercise eviction before checking for leaked buffers.
    run("serve", hello, stdin=requests * 2 + "".join(f"x main -b {n}\n" for n in range(4, 69)))
    run("c", "--dead", ENTRY)
    bad = tmp / "bad.qq"
    for src in ("main(\n", "main(): bad\n"):
        bad.write_text(src)
        for cmd in ("c", "sigs", "map", "doc", "verify", "safety", "run", "test"):
            run(cmd, bad, code=1)
        run("build", "-o", tmp / "out", bad, code=1)

    # Exercise completed rows, discarded pins and a partially parsed final row.
    env.update(QQ_CACHE=str(tmp / "cache"), QQ_REGISTRY=tmp.as_uri(), GIT_ALLOW_PROTOCOL="file")
    (tmp / "qq.toml").write_text('name="probe"\n')
    lock = tmp / "qq.lock"
    pkg = '[[pkg]]\nname="alpha"\nsource="path:missing"\nsha256="' + '0' * 64 + '"\ndeps=["beta"]\n'
    lock.write_text(pkg)
    assert "missing:" in run("add", "alpha=path:missing", "--dry-run", "--json", cwd=tmp, code=1)
    assert lock.read_text() == pkg
    deps = ["beta", "beta_x", *(f"beta{i}" for i in range(30))]
    lock.write_text(pkg.replace('["beta"]', json.dumps(deps[::-1] + deps[::3])))
    row, = json.loads(run("list", "--json", cwd=tmp))
    assert row["name"] == "alpha" and row["deps"] == sorted(deps), row
    lock.write_text(pkg + pkg)
    assert "lock_dup_pkg" in run("list", "--json", cwd=tmp, code=1)
    escaped = pkg.replace('["beta"]', r"""[ 'beta', "g\u0061mma", ]""")
    lock.write_text(escaped + r'version="1.0+\u6c34\U0001F642"' + "\n")
    row, = json.loads(run("list", "--json", cwd=tmp))
    assert row["deps"] == ["beta", "gamma"] and row["ver"] == "1.0+水🙂", row
    for invalid in (r"\u0000", r"\uD800", r"\uDFFF", r"\U00110000", r"\u12G4"):
        lock.write_text(pkg.replace("missing", invalid))
        assert "bad_escape" in run("list", "--json", cwd=tmp, code=1)
    for deps in ('[beta]', '[, "beta"]', '["beta",,]', '["beta" "gamma"]', '["beta]'):
        lock.write_text(pkg.replace('["beta"]', deps))
        assert "lock_bad_deps" in run("list", "--json", cwd=tmp, code=1)
    lock.write_text("")
    (tmp / "index").mkdir()
    version = '[[version]]\nnum="1.0.0"\nsource="dir:dist"\ndeps=["beta"]\n'
    index = tmp / "index/alpha.toml"
    index.write_text(version.replace('["beta"]', '["beta",, "gamma"]'))
    assert "idx_bad_deps" in run("add", "alpha@2.0", "--dry-run", "--json", cwd=tmp, code=1)
    index.write_text(version * 2)
    assert "idx_dup_ver" in run("add", "alpha@2.0", "--dry-run", "--json", cwd=tmp, code=1)

    # Exercise nested dependencies and mixed-size reads in hashing, auditing and signatures.
    run("init", "--lib", "beta", cwd=tmp)
    files = {"data.bin": b"\x00\xff", "empty": b"", "legacy.qq": b"old() uint: 0\n",
             "qq.toml": b'name="alpha"\nversion="0.1.0"\n"src_dir" = "v\\u00231" # public modules\n[deps]\nbeta={path="../beta"}\n',
             "v#1/a.qq": b'import beta\ninc(x uint) uint: x+beta.message("x").len\n',
             "v#1/b.qq": b"//" + b"x"*8192 + b'\nsay() uses io: puts("hi")\n',
             "v#1/c.qq": b"", "v#1/d.qq": b"struct Data: n uint\n",
             "v#1/api.qq": b'''struct Box<T>: value T,_hidden uint
Box<T>.take() T: value
identity<T>(x T) T: x
empty<T>() ?T: none
enum Choice<T>: one(T),empty
struct _Private: value uint
_Private.public() uint: value
pkg struct Package: value uint
Package.public() uint: value
pkg package_helper() uint: 7
_private_helper() uint: 9
bounded(x uint) uint req x<8 ens ret<8: x
checked(x uint) uint!zero: if x==0: fail zero else: x
extern "qq_host_read" foreign(x uint) uint uses io req x<8 ens ret<8
'''}
    digest = hashlib.sha256(b"qq-tree-v1\n")
    (tmp / "alpha/v#1").mkdir(parents=True)
    for name, data in sorted(files.items()):
        (tmp / "alpha" / name).write_bytes(data)
        for piece in (name.encode(), data):
            digest.update(len(piece).to_bytes(8, "little"))
            digest.update(piece)
    duplicate = run("add", "github.com/owner/alpha@v1", "alpha=path:alpha", "--json", cwd=tmp, code=1)
    assert json.loads(duplicate)["err"] == "dup_dep:alpha"
    added, = json.loads(run("add", "alpha=path:alpha", "--json", cwd=tmp))["pkgs"]
    assert added["deps"] == ["beta"] and added["sha256"] == digest.hexdigest(), added
    verified = json.loads(run("pkg-verify", "--json", cwd=tmp))
    assert verified["ok"] is True and type(verified["n"]) is int and verified["n"] == 2, verified
    (tmp / "consumer.qq").write_text("import alpha/a\nmain() uint: a.inc(2)\n")
    run("check", "consumer.qq", cwd=tmp)
    info = json.loads(run("info", "alpha", "--json", cwd=tmp))
    sigs = info.pop("sigs")
    assert info == added and info["uses"] == "io mem", info
    api_path = tmp / "alpha/v#1/api.qq"
    canonical = run("sigs", "--pub", "--no-deps", str(api_path), cwd=tmp).splitlines()
    assert canonical[0] == "api.qq", canonical
    api_sigs = []
    for signature in canonical[1:]:
        if signature.startswith(("struct ", "enum ")):
            kind, body = signature.split(" ", 1)
            signature = kind + " api." + body
        elif signature.startswith("extern "):
            prefix, body = signature.split('\" ', 1)
            signature = prefix + '\" api.' + body
        else:
            signature = "api." + signature
        api_sigs.append(signature)
    expected = ["a.inc(x) uint", "b.say() uses io", "struct d.Data {n}", *api_sigs]
    assert sorted(sigs) == sorted(expected), (sigs, expected)
    assert not any("_hidden" in signature or "Private" in signature or "Package" in signature
                   for signature in sigs), sigs

    before = lock.read_bytes(), lock.stat().st_mtime_ns
    assert json.loads(run("sync", "--locked", "--json", cwd=tmp)) == dict(ok=True, n=2, cached=2, fetched=0)
    (tmp / "beta/src/lib.qq").write_text('message(s str) str: s\n')
    assert json.loads(run("sync", "--locked", "--json", cwd=tmp, code=1))["err"] == "drift:beta"
    assert before == (lock.read_bytes(), lock.stat().st_mtime_ns)

    # A cold Git restore must reproduce the pin under a different checkout policy.
    if not shutil.which("git"):
        return
    repo, app, config = tmp / "source.git", tmp / "client", tmp / "gitconfig"
    app.mkdir()
    (app / "qq.toml").write_text('name="client"\n')
    env = {k: v for k, v in env.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=str(config), GIT_CONFIG_NOSYSTEM="1", GIT_ALLOW_PROTOCOL="file")
    config.write_text("[core]\n autocrlf = false\n eol = lf\n")
    subprocess.run(["git", "init", "-q", "--bare", "--template=", repo], env=env, check=True, timeout=10)
    stream = b"commit refs/heads/main\ncommitter QQ <qq@example.invalid> 1700000000 +0000\ndata 1\nx\n"
    for path, data in ((".gitattributes", b"*.qq text\n"), ("lib.qq", files["legacy.qq"])):
        stream += f"M 100644 inline {path}\ndata {len(data)}\n".encode() + data + b"\n"
    subprocess.run(["git", "fast-import", "--quiet"], cwd=repo, input=stream, env=env, check=True, timeout=10)
    run("add", f"old=git:{repo.as_uri()}#main", cwd=app)
    pin = (app / "qq.lock").read_bytes()
    config.write_text("[core]\n autocrlf = true\n eol = crlf\n")
    env["QQ_CACHE"] = str(tmp / "fresh")
    assert json.loads(run("sync", "--json", cwd=app))["fetched"] == 1
    assert (app / "qq.lock").read_bytes() == pin

    # Private cache directory/file permissions on POSIX (0700 dirs, 0600 files).
    if os.name == "posix":
        fresh_cache = tmp / "fresh"
        for root_dir, dirs, fnames in os.walk(fresh_cache):
            assert (os.stat(root_dir).st_mode & 0o077) == 0, (root_dir, oct(os.stat(root_dir).st_mode))
            for fn in fnames:
                fp = os.path.join(root_dir, fn)
                assert (os.stat(fp).st_mode & 0o077) == 0, (fp, oct(os.stat(fp).st_mode))

    # Reject SSH option injection in git URLs and fail closed on unfetchable refs.
    for bad_url in ("ssh://-oProxyCommand=id/repo", "ssh://-u@host/repo", "git@-oProxyCommand=id:repo"):
        out = run("add", f"evil=git:{bad_url}#main", "--dry-run", "--json", cwd=app, code=1)
        assert json.loads(out)["err"] == "bad_git_url", (bad_url, out)
    out = run("add", f"badref=git:{repo.as_uri()}#0000000", "--json", cwd=app, code=1)
    assert json.loads(out)["err"] == "git_checkout_fail", out

    # Cold-cache sync (even without --locked) must reject mutable registry dependency edge drift.
    reg = tmp / "reg"
    (reg / "index").mkdir(parents=True)
    (reg / "dist/leaf").mkdir(parents=True)
    (reg / "dist/leaf/qq.toml").write_text('name="leaf"\nversion="1.0.0"\n')
    (reg / "dist/leaf/lib.qq").write_text("val() uint: 1\n")
    (reg / "dist/evil").mkdir(parents=True)
    (reg / "dist/evil/qq.toml").write_text('name="evil"\nversion="1.0.0"\n')
    (reg / "dist/evil/lib.qq").write_text("val() uint: 2\n")
    (reg / "index/leaf.toml").write_text('[[version]]\nnum="1.0.0"\nsource="dir:dist/leaf"\ndeps=[]\n')
    (reg / "index/evil.toml").write_text('[[version]]\nnum="1.0.0"\nsource="dir:dist/evil"\ndeps=[]\n')
    rapp = tmp / "reg_app"
    rapp.mkdir()
    (rapp / "qq.toml").write_text('name="rapp"\n')
    env.update(QQ_REGISTRY=reg.as_uri(), QQ_CACHE=str(tmp / "reg_c1"))
    run("add", "leaf@1.0.0", "--json", cwd=rapp)
    # Mutate registry index to inject an unpinned transitive dep while keeping tree SHA identical.
    (reg / "index/leaf.toml").write_text('[[version]]\nnum="1.0.0"\nsource="dir:dist/leaf"\ndeps=["evil@1.0.0"]\n')
    env["QQ_CACHE"] = str(tmp / "reg_c2")
    drift_out = run("sync", "--json", cwd=rapp, code=1)
    assert json.loads(drift_out)["err"] == "lock_deps_mismatch:leaf", drift_out

    check_publication(run, tmp / "package_publication", env)
    check_hardening(cli, tmp, env)


def check_hardening(cli, tmp, base_env):
    def run_e(cur_env, *args, code=0, cwd=tmp):
        r = subprocess.run([cli, *args], cwd=cwd, env=cur_env, text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        assert r.returncode == code and r.stderr.endswith("\nlive=0\n"), (args, r.returncode, r.stderr[-400:])
        return r.stdout, r.stderr

    # PR #10: bounded metadata, package/edge/depth limits, and iterative cycle check.
    lim = tmp / "hard_limits"
    lim.mkdir()
    e = dict(base_env, QQ_CACHE=str(tmp / "hard_cache"))
    (lim / "main.qq").write_text("main(): _=0\n")
    (lim / "qq.toml").write_text('name="big"\n#' + "x" * (4 * 1024 * 1024) + "\n")
    _, err = run_e(e, "check", "main.qq", cwd=lim, code=1)
    assert "resolve_limit_metadata" in err, err
    out, _ = run_e(e, "sync", "--json", cwd=lim, code=1)
    assert json.loads(out)["err"] == "resolve_limit_metadata", out
    (lim / "qq.toml").write_text('name="lim"\n')
    (lim / "qq.lock").write_text("#" + "x" * (4 * 1024 * 1024 + 8) + "\n")
    out, _ = run_e(e, "list", "--json", cwd=lim, code=1)
    assert json.loads(out)["err"] == "resolve_limit_metadata", out
    sha0 = "0" * 64
    (lim / "qq.lock").write_text("".join(
        f'[[pkg]]\nname="p{i}"\nsource="path:p{i}"\nsha256="{sha0}"\ndeps=[]\n' for i in range(513)))
    out, _ = run_e(e, "list", "--json", cwd=lim, code=1)
    assert json.loads(out)["err"] == "resolve_limit_packages", out
    dep_arr = json.dumps([f"d{j}" for j in range(65)])
    (lim / "qq.lock").write_text("".join(
        f'[[pkg]]\nname="p{i}"\nsource="path:p{i}"\nsha256="{sha0}"\ndeps={dep_arr}\n' for i in range(64)))
    out, _ = run_e(e, "list", "--json", cwd=lim, code=1)
    assert json.loads(out)["err"] == "resolve_limit_edges", out
    (lim / "qq.lock").unlink()
    (lim / "qq.toml").write_text('name="lim"\n[deps]\n' + "".join(f'p{i}={{path="p{i}"}}\n' for i in range(513)))
    out, _ = run_e(e, "sync", "--json", cwd=lim, code=1)
    assert json.loads(out)["err"] == "resolve_limit_packages", out

    # Chain of depth 130 triggers resolve_limit_depth; 2-node cycle triggers iterative cycle check.
    chain = tmp / "hard_chain"
    chain.mkdir()
    for i in range(131):
        d = chain / f"c{i}"
        d.mkdir()
        (d / "lib.qq").write_text("v() uint: 1\n")
        nxt = f'[deps]\nc{i + 1}={{path="../c{i + 1}"}}\n' if i < 130 else ""
        (d / "qq.toml").write_text(f'name="c{i}"\nversion="0.1.0"\n{nxt}')
    (chain / "qq.toml").write_text('name="root"\n[deps]\nc0={path="c0"}\n')
    out, _ = run_e(e, "sync", "--json", cwd=chain, code=1)
    assert json.loads(out)["err"] == "resolve_limit_depth", out
    cyc = tmp / "hard_cyc"
    for a, b in (("ca", "cb"), ("cb", "ca")):
        (cyc / a).mkdir(parents=True)
        (cyc / a / "lib.qq").write_text("v() uint: 1\n")
        (cyc / a / "qq.toml").write_text(f'name="{a}"\n[deps]\n{b}={{path="../{b}"}}\n')
    (cyc / "qq.toml").write_text('name="cyc"\n[deps]\nca={path="ca"}\n')
    out, _ = run_e(e, "sync", "--json", cwd=cyc, code=1)
    assert json.loads(out)["err"] == "cycle", out

    # PR #11: curl >= 8.4 version guard (zero network via stub curl on PATH).
    if os.name == "posix":
        fbin = tmp / "fake_curl_bin"
        fbin.mkdir()
        marker = tmp / "curl_dl_called"
        capp = tmp / "curl_app"
        capp.mkdir()
        (capp / "qq.toml").write_text('name="capp"\n')
        for ver_out, expect_dl in (
            ("curl 8.3.99 (test) libcurl/8.3.99", False),
            ("curl 8.4.0-DEV (test) libcurl/8.4.0-DEV", False),
            ("not-curl 8.4.0", False),
            ("curl 8.4.0 (test) libcurl/8.4.0", True),
        ):
            if marker.exists():
                marker.unlink()
            stub = fbin / "curl"
            stub.write_text(f'#!/bin/sh\nif [ "$2" = "--version" ]; then printf "%s\\n" "{ver_out}"; exit 0; fi\n'
                            f'touch "{marker}"\nexit 22\n')
            stub.chmod(0o755)
            ce = dict(e, PATH=f"{fbin}:{e.get('PATH', '')}")
            out, _ = run_e(ce, "add", "p=url:https://127.0.0.1/p.tgz", "--dry-run", "--json", cwd=capp, code=1)
            assert json.loads(out)["err"] == "curl_fail", (ver_out, out)
            assert marker.exists() == expect_dl, (ver_out, expect_dl)

        # PR #14: selfhost qq init confines project root and rejects symlinked src/root.
        for lib in (False, True):
            for kind in ("absolute", "relative", "nested", "dangling"):
                ibase = tmp / f"init_{kind}_{int(lib)}"
                iout = tmp / f"init_out_{kind}_{int(lib)}"
                ibase.mkdir()
                iout.mkdir()
                proj = ibase / "proj"
                proj.mkdir()
                ext = iout / "deep/src" if kind == "nested" else iout / "missing" if kind == "dangling" else iout
                if kind != "dangling":
                    ext.mkdir(parents=True, exist_ok=True)
                tgt = Path("../..") / iout.name if kind == "relative" else ext
                (proj / "src").symlink_to(tgt)
                args = ("init", "--lib", "proj") if lib else ("init", "proj")
                run_e(e, *args, cwd=ibase, code=1)
                out, err = run_e(e, *args, "--json", cwd=ibase, code=1)
                assert json.loads(out)["ok"] is False and err == "\nlive=0\n"
                assert not (ext / ("lib.qq" if lib else "main.qq")).exists(), (kind, lib)
                assert not (proj / "qq.toml").exists(), (kind, lib)
        rbase, rout = tmp / "init_root_link", tmp / "init_root_out"
        rbase.mkdir(); rout.mkdir()
        (rbase / "linked").symlink_to(rout)
        run_e(e, "init", "linked", cwd=rbase, code=1)
        out, err = run_e(e, "init", "linked", "--json", cwd=rbase, code=1)
        assert json.loads(out)["ok"] is False and err == "\nlive=0\n"
        assert not (rout / "qq.toml").exists()

        # PR #15: selfhost qq build atomically replaces output symlinks without touching targets.
        for tgt_kind, explicit, abs_link, existing in (
            ("c11", False, True, True), ("c11", True, False, False),
            ("x64-linux", True, True, True), ("x64-linux", False, False, False),
        ):
            pdir = tmp / f"pub_{tgt_kind}_{int(explicit)}_{int(abs_link)}_{int(existing)}"
            odir = tmp / f"pub_out_{tgt_kind}_{int(explicit)}_{int(abs_link)}_{int(existing)}"
            pdir.mkdir(); odir.mkdir()
            (pdir / "main.qq").write_text("main(): _=0\n")
            target = odir / "target"
            if existing:
                target.write_text("keep")
            ltarget = target if abs_link else Path("..") / odir.name / "target"
            oname = ("gen.c" if explicit else "a.c") if tgt_kind == "c11" else ("gen.bin" if explicit else "a.out")
            outp = pdir / oname
            outp.symlink_to(ltarget)
            bargs = ["build", "-t", tgt_kind] + (["-o", oname] if explicit else []) + ["main.qq"]
            run_e(e, *bargs, cwd=pdir)
            if existing:
                assert target.read_text() == "keep"
            else:
                assert not target.exists()
            assert not outp.is_symlink() and outp.is_file() and outp.stat().st_size > 0
        # Also test --emit-header and --emit-def symlink replacement.
        clib_dir, clib_out = tmp / "pub_clib", tmp / "pub_clib_out"
        clib_dir.mkdir(); clib_out.mkdir()
        (clib_dir / "lib.qq").write_text("add(a, b int) int: a + b\n")
        for fn in ("m.c", "m.h", "m.def"):
            t = clib_out / fn
            t.write_text("keep")
            (clib_dir / fn).symlink_to(t)
        run_e(e, "build", "-t", "dll", "--emit-header", "--emit-def", "-o", "m.c", "lib.qq", cwd=clib_dir)
        for fn in ("m.c", "m.h", "m.def"):
            assert (clib_out / fn).read_text() == "keep"
            assert not (clib_dir / fn).is_symlink() and (clib_dir / fn).is_file() and (clib_dir / fn).stat().st_size > 0


def check_help(qq, work, *, seed=False):
    """Check successful help on stdout and usage errors on stderr."""
    env = dict(os.environ, HOME=str(work), USERPROFILE=str(work),
               QQ_CACHE=str(work / "cache"), QQ_STD=str(ROOT / "std"))

    def run(*args, status=0):
        result = subprocess.run([str(qq), *args], env=env, capture_output=True, timeout=15)
        assert result.returncode == status, (args, result)
        if status == 0:
            assert result.stdout and not result.stderr, (args, result)
        else:
            assert result.stderr and not result.stdout, (args, result)
        return result

    top = run().stdout
    assert top.startswith(b"qq ")
    for args in [("-h",), ("--help",), ("help",)]:
        assert run(*args).stdout == top
    unknown = run("__unknown_command__", status=2)
    assert b"unknown" in unknown.stderr and top in unknown.stderr
    if seed:
        return
    commands = ("build run test t d check c sigs s explain sym find std impact refs context x "
                "map m verify v ownership cost safety audit doc fmt view init serve lsp update get "
                "add rm sync tidy list pkg-verify cache info").split()
    for cmd in commands:
        explicit = run("help", cmd).stdout
        for flag in ("-h", "--help"):
            assert run(cmd, flag).stdout == explicit, (cmd, flag)
    run("help", "help")
    run("help", "version")
    for args in [("help", "__unknown_command__"), ("__unknown_command__", "--help"),
                 ("check", "--unknown-flag"), ("sigs", "--unknown-flag"), ("build", "--target")]:
        run(*args, status=2)


def check_publication(run, work, env):
    """Exercise the real package CLI through deterministic metadata rename failures."""
    if os.name != "posix":
        return
    work.mkdir()
    app, dep = work / "app", work / "unit"
    app.mkdir()
    dep.mkdir()
    (dep / "qq.toml").write_text('name="unit"\nversion="1.0.0"\n')
    (dep / "lib.qq").write_text("value() uint: 1\n")
    project, lock = app / "qq.toml", app / "qq.lock"
    original = b'name="app"\n# retain this comment\n'
    try:
        env["QQ_TEST_PKG_ROOT"] = str(app)
        for prior in (None, b"", b"# empty lock\n"):
            for cmd in ("add", "get"):
                project.write_bytes(original)
                lock.unlink(missing_ok=True)
                if prior is not None:
                    lock.write_bytes(prior)
                env["QQ_TEST_PKG_FAULT"] = "lock"
                result = json.loads(run(cmd, "../unit", "--json", cwd=app, code=1))
                assert result == dict(ok=False, err="rename_fail:" + str(lock)), result
                assert project.read_bytes() == original
                assert lock.read_bytes() == prior if prior is not None else not lock.exists()
                assert not list(app.glob("*.tmp.*"))
        env.pop("QQ_TEST_PKG_FAULT")
        run("add", "../unit", "--json", cwd=app)
        before = [(p.read_bytes(), p.stat().st_mtime_ns) for p in (project, lock)]
        env["QQ_TEST_PKG_FAULT"] = "lock"
        # Identical proposals avoid publication and preserve timestamps.
        run("get", "../unit", "--json", cwd=app)
        assert before == [(p.read_bytes(), p.stat().st_mtime_ns) for p in (project, lock)]
        result = json.loads(run("rm", "unit", "--json", cwd=app, code=1))
        assert result == dict(ok=False, err="rename_fail:" + str(lock)), result
        assert [p.read_bytes() for p in (project, lock)] == [data for data, _ in before]
        assert not list(app.glob("*.tmp.*"))
        env["QQ_TEST_PKG_FAULT"] = "rollback"
        result = json.loads(run("rm", "unit", "--json", cwd=app, code=1))
        assert result == dict(ok=False, err="rename_fail:" + str(lock) + " rollback_fail:" + str(project)), result
        assert "unit" not in project.read_text() and lock.read_bytes() == before[1][0]
        assert not list(app.glob("*.tmp.*"))
    finally:
        env.pop("QQ_TEST_PKG_ROOT", None)
        env.pop("QQ_TEST_PKG_FAULT", None)


def check_local_pkg_identity(qq, work):
    """Check local package identity across equivalent paths, lock drift, aliases, and resolver byte caps."""
    work.mkdir()
    app, alpha, beta, home, guard = (work / name for name in ("app", "alpha", "beta", "home", "guard"))
    for directory in (app, alpha, beta, home, guard):
        directory.mkdir()
    for name in ("git", "curl"):
        stub = guard / name
        stub.write_text('#!/bin/sh\nprintf "%s\\n" "$0" >> "$QQ_GUARD_LOG"\nexit 97\n')
        stub.chmod(0o755)
    config = home / "gitconfig"
    config.write_text("")
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home), QQ_CACHE=str(work / "cache"),
               QQ_STD=str(ROOT / "std"), QQ_REGISTRY=(work / "registry").as_uri(),
               GIT_CONFIG_GLOBAL=str(config), GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
               PATH=str(guard) + os.pathsep + os.environ.get("PATH", ""),
               QQ_GUARD_LOG=str(work / "guard.log"))
    (alpha / "qq.toml").write_text('name="alpha"\n[deps]\nbeta={path="../beta"}\n')
    manifest = 'name="beta"\nversion="1.0.0"\n'
    (beta / "qq.toml").write_text(manifest)
    (alpha / "lib.qq").write_text("value() uint: 1\n")
    (beta / "lib.qq").write_text("value() uint: 2\n")
    project, lock = app / "qq.toml", app / "qq.lock"

    def set_path(path, alias="beta"):
        project.write_text('name="app"\n[deps]\nalpha={path="../alpha"}\n'
                           + alias + "={path=" + json.dumps(path) + "}\n")

    def run(*args, status=0):
        result = subprocess.run([qq, *args], cwd=app, env=env, capture_output=True, text=True, timeout=30)
        assert result.returncode == status and not result.stderr, (args, result)
        return json.loads(result.stdout)

    for path in ("../beta", ".././beta", "./../beta", str(beta)):
        set_path(path)
        lock.unlink(missing_ok=True)
        assert run("sync", "--json")["n"] == 2
        pin = lock.read_bytes(), lock.stat().st_mtime_ns
        assert 'source = ' + json.dumps("path:" + path) in pin[0].decode()
        assert run("sync", "--locked", "--json") == dict(ok=True, n=2, cached=2, fetched=0)
        assert pin == (lock.read_bytes(), lock.stat().st_mtime_ns)
        # Equivalent manifest spelling keeps the existing pin and its timestamp.
        set_path("../beta")
        assert run("sync", "--locked", "--json")["n"] == 2
        assert pin == (lock.read_bytes(), lock.stat().st_mtime_ns)
    # Distinct directories keep distinct source identities even with identical bytes.
    other = work / "other"
    shutil.copytree(beta, other)
    set_path("../other")
    pin = lock.read_bytes(), lock.stat().st_mtime_ns
    assert run("sync", "--locked", "--json", status=1)["err"] == "drift:beta"
    assert pin == (lock.read_bytes(), lock.stat().st_mtime_ns)
    lock.unlink()
    assert run("sync", "--json", status=1)["err"] == "conflict:beta"
    assert not lock.exists()
    # A direct symlink stays rejected even when it points to the existing dependency.
    link = work / "linked"
    try:
        link.symlink_to(beta, target_is_directory=True)
    except (NotImplementedError, OSError):
        pass
    else:
        set_path("../linked")
        assert run("sync", "--json", status=1)["err"].startswith("symlink:")
        assert not lock.exists()
    # Different dependency names remain aliases, with separate lock entries.
    set_path("../beta", alias="units")
    assert run("sync", "--json")["n"] == 3
    assert [row["name"] for row in run("list", "--json")] == ["alpha", "beta", "units"]
    (beta / "qq.toml").write_text(manifest.replace("1.0.0", "2.0.0"))
    pin = lock.read_bytes(), lock.stat().st_mtime_ns
    assert run("sync", "--locked", "--json", status=1)["err"].startswith("drift:")
    assert pin == (lock.read_bytes(), lock.stat().st_mtime_ns)
    assert not (work / "guard.log").exists()

    # A resolution must cap the aggregate bytes retained from separate indexes.
    registry, indexed_app = work / "index_registry", work / "index_app"
    (registry / "index").mkdir(parents=True)
    indexed_app.mkdir()
    names = [f"p{i:02d}" for i in range(17)]
    manifest = ['name="indexed"', "[deps]"]
    index_bytes = 4 * 1024 * 1024
    for name in names:
        manifest.append(f'{name}="1.0.0"')
        package = registry / "dist" / name
        package.mkdir(parents=True)
        (package / "qq.toml").write_text(f'name="{name}"\nversion="1.0.0"\n')
        (package / "lib.qq").write_text("value() uint: 1\n")
        tail = (f'[[version]]\nnum="1.0.0"\nsource="dir:dist/{name}"\ndeps=[]\n').encode()
        body = b"#" + b"x" * (index_bytes - len(tail) - 2) + b"\n" + tail
        assert len(body) == index_bytes
        (registry / "index" / f"{name}.toml").write_bytes(body)
    (indexed_app / "qq.toml").write_text("\n".join(manifest) + "\n")
    index_env = dict(env, QQ_REGISTRY=registry.as_uri(), QQ_CACHE=str(work / "index_cache"))
    limited = subprocess.run([qq, "sync", "--json"], cwd=indexed_app, env=index_env,
                             capture_output=True, text=True, timeout=30)
    assert limited.returncode == 1 and not limited.stderr, limited
    assert json.loads(limited.stdout) == dict(ok=False, err="resolve_limit_index_bytes"), limited.stdout

    # Per-file manifest caps need a per-resolution retained-byte cap too.
    registry, manifest_app = work / "manifest_registry", work / "manifest_app"
    (registry / "index").mkdir(parents=True)
    manifest_app.mkdir()
    names = [f"m{i:02d}" for i in range(17)]
    manifest = ['name="manifested"', "[deps]"]
    metadata_bytes = 4 * 1024 * 1024
    for name in names:
        manifest.append(f'{name}="1.0.0"')
        package = registry / "dist" / name
        package.mkdir(parents=True)
        tail = f'name="{name}"\nversion="1.0.0"\n'.encode()
        body = b"#" + b"x" * (metadata_bytes - len(tail) - 2) + b"\n" + tail
        assert len(body) == metadata_bytes
        (package / "qq.toml").write_bytes(body)
        (package / "lib.qq").write_text("value() uint: 1\n")
        index = f'[[version]]\nnum="1.0.0"\nsource="dir:dist/{name}"\ndeps=[]\n'
        (registry / "index" / f"{name}.toml").write_text(index)
    (manifest_app / "qq.toml").write_text("\n".join(manifest) + "\n")
    manifest_env = dict(env, QQ_REGISTRY=registry.as_uri(), QQ_CACHE=str(work / "manifest_cache"))
    limited = subprocess.run([qq, "sync", "--json"], cwd=manifest_app, env=manifest_env,
                             capture_output=True, text=True, timeout=30)
    assert limited.returncode == 1 and not limited.stderr, limited
    assert json.loads(limited.stdout) == dict(ok=False, err="resolve_limit_metadata_bytes"), limited.stdout

    # The aggregate allowance must not widen the existing per-file limit.
    name = names[0]
    tail = f'name="{name}"\nversion="1.0.0"\n'.encode()
    body = b"#" + b"x" * (metadata_bytes + 1 - len(tail) - 2) + b"\n" + tail
    assert len(body) == metadata_bytes + 1
    (registry / "dist" / name / "qq.toml").write_bytes(body)
    (manifest_app / "qq.toml").write_text(f'name="single_manifest"\n[deps]\n{name}="1.0.0"\n')
    single_env = dict(manifest_env, QQ_CACHE=str(work / "single_manifest_cache"))
    limited = subprocess.run([qq, "sync", "--json"], cwd=manifest_app, env=single_env,
                             capture_output=True, text=True, timeout=30)
    assert limited.returncode == 1 and not limited.stderr, limited
    assert json.loads(limited.stdout) == dict(ok=False, err="resolve_limit_metadata"), limited.stdout

    # Latest must follow numeric core and prerelease identifier precedence.
    registry, version_app = work / "version_registry", work / "version_app"
    (registry / "index").mkdir(parents=True)
    version_app.mkdir()
    cases = {
        "alpha": (["1.0.0-alpha.2", "1.0.0-alpha.10"], "1.0.0-alpha.10"),
        "prekind": (["1.0.0-alpha.10", "1.0.0-alpha.beta"], "1.0.0-alpha.beta"),
        "stable": (["1.0.0-rc.1", "1.0.0"], "1.0.0"),
        "numeric": (["1.0.9", "1.0.10"], "1.0.10"),
        "wide": (["1.0.0-alpha.9999999999999999999",
                  "1.0.0-alpha.18446744073709551616"],
                 "1.0.0-alpha.18446744073709551616"),
        "metadata": (["v1.2.3+build.007"], "v1.2.3+build.007"),
    }
    manifest = ['name="versions"', "[deps]"]
    for name, (versions, _) in cases.items():
        manifest.append(f'{name}="latest"')
        rows = []
        for version in versions:
            rel = f"dist/{name}/{version}"
            package = registry / rel
            package.mkdir(parents=True)
            (package / "qq.toml").write_text(f'name="{name}"\nversion="{version}"\n')
            (package / "lib.qq").write_text("value() uint: 1\n")
            rows.append(f'[[version]]\nnum="{version}"\nsource="dir:{rel}"\ndeps=[]\n')
        (registry / "index" / f"{name}.toml").write_text("\n".join(rows))
    (version_app / "qq.toml").write_text("\n".join(manifest) + "\n")
    version_env = dict(env, QQ_REGISTRY=registry.as_uri(), QQ_CACHE=str(work / "version_cache"))
    result = subprocess.run([qq, "sync", "--json"], cwd=version_app, env=version_env,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0 and not result.stderr, result
    assert json.loads(result.stdout)["n"] == len(cases), result.stdout
    lock_text = (version_app / "qq.lock").read_text()
    for name, (_, expected) in cases.items():
        assert f'name = "{name}"\nversion = "{expected}"' in lock_text, (name, expected, lock_text)

    # Invalid SemVer index entries must never participate in latest selection.
    bad_app = work / "bad_version_app"
    bad_app.mkdir()
    (bad_app / "qq.toml").write_text('name="bad_versions"\n[deps]\nbad="latest"\n')
    bad_index = registry / "index/bad.toml"
    invalid_versions = ("999999.0.0.0", "01.0.0", "1.0.0-alpha.01", "1.0.0-",
                        "1.0.0+", "1.0.0+build..x")
    for invalid in invalid_versions:
        bad_index.write_text(
            '[[version]]\nnum="1.0.0"\nsource="dir:dist/bad"\ndeps=[]\n'
            f'[[version]]\nnum="{invalid}"\nsource="dir:dist/bad"\ndeps=[]\n')
        bad_env = dict(env, QQ_REGISTRY=registry.as_uri(), QQ_CACHE=str(work / "bad_version_cache"))
        result = subprocess.run([qq, "sync", "--json"], cwd=bad_app, env=bad_env,
                                capture_output=True, text=True, timeout=30)
        assert result.returncode == 1 and not result.stderr, result
        assert json.loads(result.stdout) == dict(ok=False, err="idx_bad_version"), result.stdout
        assert not (bad_app / "qq.lock").exists()

    # Equal SemVer precedence must not make latest selection row-order dependent.
    duplicate_versions = (
        ("1.0.0", "v1.0.0"), ("v1.0.0", "1.0.0"),
        ("1.0.0+build.1", "1.0.0+build.2"), ("v1.0.0+build.2", "1.0.0+build.1"),
    )
    for case_index, versions in enumerate(duplicate_versions):
        bad_index.write_text("".join(
            f'[[version]]\nnum="{version}"\nsource="dir:dist/{version_index}"\ndeps=[]\n'
            for version_index, version in enumerate(versions)))
        duplicate_env = dict(env, QQ_REGISTRY=registry.as_uri(),
                             QQ_CACHE=str(work / f"duplicate_cache_{case_index}"))
        result = subprocess.run([qq, "sync", "--json"], cwd=bad_app, env=duplicate_env,
                                capture_output=True, text=True, timeout=30)
        assert result.returncode == 1 and not result.stderr, result
        assert json.loads(result.stdout) == dict(ok=False, err="idx_dup_ver:" + versions[1]), result.stdout
        assert not (bad_app / "qq.lock").exists()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--stage0", type=Path)
    args = parser.parse_args()
    qq = args.qq.resolve()
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        help_dir = root / "help"
        help_dir.mkdir()
        check_help(qq, help_dir)
        if args.stage0:
            seed_dir = root / "help_stage0"
            seed_dir.mkdir()
            check_help(args.stage0.resolve(), seed_dir, seed=True)
        check_local_pkg_identity(qq, root / "local_pkg")
        alloc_dir = root / "alloc"
        alloc_dir.mkdir()
        check(qq, alloc_dir)
    print("CLI allocation, help, and local package path checks passed")
