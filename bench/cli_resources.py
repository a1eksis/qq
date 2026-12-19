#!/usr/bin/env python3
"""Check the self-hosted CLI's outstanding allocation count on success and error exits."""
import argparse
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRY = "selfhost/src/main.qq"

# Intercept calls made by generated code only. realpath(p,NULL) also returns owned storage.
COUNTERS = r"""
static long live;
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


def check(qq, tmp):
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    cli = build(qq, tmp, env)

    def run(*args, code=0, stdin="", cwd=ROOT):
        r = subprocess.run([cli, *args], cwd=cwd, env=env, input=stdin, text=True,
                           stdout=subprocess.DEVNULL if cwd == ROOT else subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        assert r.returncode == code and r.stderr.endswith("\nlive=0\n"), (args, r.returncode, r.stderr[-400:])
        return r.stdout

    hello = "examples/hello.qq"
    for cmd in ("c", "sigs", "m", "map --json --dead", "doc", "v", "safety --json", "x main", "run -t interp"):
        run(*cmd.split(), hello)
    for target in ("aarch64", "x64-linux", "wasm32", "c11"):
        run("build", "-t", target, "-o", tmp / "out", hello)
    run("serve", hello, stdin="c\nsafety\ns\nx main\n" * 3)
    run("c", "--dead", ENTRY)
    bad = tmp / "bad.qq"
    for src in ("main(\n", "main(): bad\n"):
        bad.write_text(src)
        for cmd in ("c", "sigs", "map", "doc", "verify", "safety", "run", "test"):
            run(cmd, bad, code=1)
        run("build", "-o", tmp / "out", bad, code=1)

    # Exercise completed rows, discarded pins and a partially parsed final row.
    env.update(QQ_CACHE=str(tmp / "cache"), QQ_REGISTRY=tmp.as_uri())
    (tmp / "qq.toml").write_text('name="probe"\n')
    lock = tmp / "qq.lock"
    pkg = '[[pkg]]\nname="alpha"\nsource="path:missing"\nsha256="' + '0' * 64 + '"\ndeps=["beta"]\n'
    lock.write_text(pkg)
    assert "alpha" in run("list", "--json", cwd=tmp)
    assert "missing:" in run("add", "alpha=path:missing", "--dry-run", "--json", cwd=tmp, code=1)
    assert lock.read_text() == pkg
    lock.write_text(pkg + pkg)
    assert "lock_dup_pkg" in run("list", "--json", cwd=tmp, code=1)
    lock.write_text(pkg.replace('["beta"]', """[ 'beta', "g\\u0061mma", ]"""))
    assert "gamma" in run("list", "--json", cwd=tmp)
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    with tempfile.TemporaryDirectory() as temp:
        check(parser.parse_args().qq.resolve(), Path(temp))
    print("CLI allocation checks passed")
