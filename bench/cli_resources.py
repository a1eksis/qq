#!/usr/bin/env python3
"""Check the self-hosted CLI's outstanding allocation count on success and error exits."""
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
    source.write_text(text.replace(marker, COUNTERS + marker, 1) + DRIVER)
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
read() uint uses mem: cached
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


def check(qq, tmp):
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    cli = build(qq, tmp, env)

    def run(*args, code=0, stdin="", cwd=ROOT):
        r = subprocess.run([cli, *args], cwd=cwd, env=env, input=stdin, text=True,
                           stdout=subprocess.DEVNULL if cwd == ROOT else subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        assert r.returncode == code and r.stderr.endswith("\nlive=0\n"), (args, r.returncode, r.stderr[-400:])
        return r.stdout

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
    check_cost(run, tmp)
    files = ("client.qq", "lib.qq", "rev.qq")
    assert run("fmt", *files, cwd=tmp) == "".join(run("fmt", f, cwd=tmp) for f in files)
    check_fmt(run, tmp)
    run("std", "--json")
    run("find", "Buf.push", "--json")
    run("find", "--json", code=2)
    hello = "examples/hello.qq"
    for cmd in ("c", "sigs", "m", "map --json --dead", "doc", "v", "safety --json", "x main", "run -t interp"):
        run(*cmd.split(), hello)
    for target in ("aarch64", "x64-linux", "wasm32", "c11"):
        run("build", "-t", target, "-o", tmp / "out", hello)
    run("serve", hello, stdin="c\nfind Buf.push\nsafety\ncost --fn main\ncost\ncost --fn missing\ns\nfind parse decimal\nx main\nrefs main\nrefs main --count\nimpact main\nimpact unknown\n" * 3)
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
    assert "alpha" in run("list", "--json", cwd=tmp)
    assert "missing:" in run("add", "alpha=path:missing", "--dry-run", "--json", cwd=tmp, code=1)
    assert lock.read_text() == pkg
    deps = ["beta", "beta_x", *(f"beta{i}" for i in range(30))]
    lock.write_text(pkg.replace('["beta"]', json.dumps(deps[::-1] + deps[::3])))
    assert json.loads(run("list", "--json", cwd=tmp))[0]["deps"] == sorted(deps)
    lock.write_text(pkg + pkg)
    assert "lock_dup_pkg" in run("list", "--json", cwd=tmp, code=1)
    lock.write_text(pkg.replace('["beta"]', """[ 'beta', "g\\u0061mma", ]"""))
    assert "gamma" in run("list", "--json", cwd=tmp)
    lock.write_text(pkg + r'version="1.0+\u6c34\U0001F642"' + "\n")
    assert json.loads(run("list", "--json", cwd=tmp))[0]["ver"] == "1.0+水🙂"
    for invalid in (r"\u0000", r"\uD800", r"\uDFFF", r"\U00110000", r"\u12G4"):
        lock.write_text(pkg.replace("missing", invalid))
        assert "bad_escape" in run("list", "--json", cwd=tmp, code=1)
    for deps in ('[beta]', '[, "beta"]', '["beta",,]', '["beta" "gamma"]', '["beta]'):
        lock.write_text(pkg.replace('["beta"]', deps))
        assert "lock_bad_deps" in run("list", "--json", cwd=tmp, code=1)
    lock.write_text("")
    (tmp / "index").mkdir()
    version = '[[version]]\nnum="1.0"\nsource="dir:dist"\ndeps=["beta"]\n'
    index = tmp / "index/alpha.toml"
    index.write_text(version.replace('["beta"]', '["beta",, "gamma"]'))
    assert "idx_bad_deps" in run("add", "alpha@2.0", "--dry-run", "--json", cwd=tmp, code=1)
    index.write_text(version * 2)
    assert "idx_dup_ver" in run("add", "alpha@2.0", "--dry-run", "--json", cwd=tmp, code=1)

    # Existing locks keep registry dependency edges authoritative during cold restores.
    locked = tmp / "locked"
    locked.mkdir()
    (locked / "qq.toml").write_text('name="locked"\n')
    for value, name in enumerate(("alpha", "beta", "gamma"), 1):
        dist = tmp / f"dist-{name}"
        (dist / "src").mkdir(parents=True)
        (dist / "qq.toml").write_text(f'name="{name}"\nversion="1.0"\n')
        (dist / "src/lib.qq").write_text(f"value() uint: {value}\n")
        edge = '\ndeps=["beta"]' if name == "alpha" else ""
        (tmp / f"index/{name}.toml").write_text(
            f'[[version]]\nnum="1.0"\nsource="dir:dist-{name}"{edge}\n')
    locked_lock = locked / "qq.lock"
    added = json.loads(run("add", "alpha@1.0", "--json", cwd=locked))["pkgs"]
    assert added[0]["deps"] == ["beta"], added
    pin = locked_lock.read_bytes()
    shutil.rmtree(tmp / "cache")
    restored = json.loads(run("sync", "--json", cwd=locked))
    assert restored["fetched"] == 2 and locked_lock.read_bytes() == pin, restored
    index.write_text(index.read_text().replace('["beta"]', '["gamma"]'))
    shutil.rmtree(tmp / "cache")
    drift = json.loads(run("sync", "--json", cwd=locked, code=1))
    assert drift["err"] == "lock_deps_mismatch:alpha", drift
    assert locked_lock.read_bytes() == pin

    # Exercise nested dependencies and mixed-size reads in hashing, auditing and signatures.
    run("init", "--lib", "beta", cwd=tmp)
    files = {"data.bin": b"\x00\xff", "empty": b"", "legacy.qq": b"old() uint: 0\n",
             "qq.toml": b'name="alpha"\nversion="0.1.0"\n"src_dir" = "v\\u00231" # public modules\n[deps]\nbeta={path="../beta"}\n',
             "v#1/a.qq": b'import beta\ninc(x uint) uint: x+beta.message("x").len\n',
             "v#1/b.qq": b"//" + b"x"*8192 + b'\nsay() uses io: puts("hi")\n',
             "v#1/c.qq": b"", "v#1/d.qq": b"struct Data: n uint\n"}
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
    assert info == added and info["uses"] == "io", info
    assert sigs == ["a.inc(x uint) uint", "b.say() uses io", "struct d.Data{n uint}"], sigs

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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    with tempfile.TemporaryDirectory() as temp:
        check(parser.parse_args().qq.resolve(), Path(temp))
    print("CLI allocation checks passed")
