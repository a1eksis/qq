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
    from .cli_resources_actions import check_cost, check_fmt, check_impact, check_init, check_refactor
    from .cli_resources_pkg import check_hardening, check_help, check_local_pkg_identity, check_publication
    from .query_session import session
else:
    from cases.composition import _RECORD_STORE
    from cli_resources_actions import check_cost, check_fmt, check_impact, check_init, check_refactor
    from cli_resources_pkg import check_hardening, check_help, check_local_pkg_identity, check_publication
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
    assert "idx_bad_deps" in run("add", "alpha@2.0.0", "--dry-run", "--json", cwd=tmp, code=1)
    index.write_text(version * 2)
    assert "idx_dup_ver" in run("add", "alpha@2.0.0", "--dry-run", "--json", cwd=tmp, code=1)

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
    (tmp / "qq.toml").write_text('name="probe"\n[allow-unsafe]\nalpha = ["extern"]\n')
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
