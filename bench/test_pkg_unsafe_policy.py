#!/usr/bin/env python3
"""Check root grants against real package pins on an offline registry and both compilers."""
import argparse
import json
import os
import select
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


class Project:
    def __init__(self, base, qq, seed):
        self.base, self.qq, self.seed = base, qq, seed
        self.app = base / "app"
        self.src = self.app / "src"
        self.doc = self.app / "qq.toml"
        self.pin = self.app / "qq.lock"
        self.cache = base / "cache"
        self.registry = base / "registry"
        for d in [self.src, self.cache, self.registry / "index"]:
            d.mkdir(parents=True)
        self.config = dict(HOME=str(base), TMPDIR=str(base), QQ_STD=str(ROOT / "std"), QQ_CACHE=str(self.cache),
                           QQ_REGISTRY=self.registry.as_uri(), QQ_CACHE_DIR=str(base / "checks"))

    def package(self, name, code, manifest=""):
        pkg = self.registry / "dist" / name
        (pkg / "src").mkdir(parents=True)
        (pkg / "qq.toml").write_text(f'name="{name}"\nversion="1.0.0"\n' + manifest)
        (pkg / "src/lib.qq").write_text(code)
        (self.registry / f"index/{name}.toml").write_text(
            f'[[version]]\nnum="1.0.0"\nsource="dir:dist/{name}"\ndeps=[]\n')
        return pkg

    def run(self, *args, tool=None, fail=()):
        cmd = [tool or self.qq, *args, "--json"]
        r = subprocess.run(cmd, cwd=self.app, text=True, capture_output=True, env=self.config, timeout=30)
        assert r.returncode == int(bool(fail)) and not r.stderr, (cmd, r)
        row = json.loads(r.stdout)
        assert all(word in r.stdout for word in fail), (cmd, fail, row)
        if fail and args[0] == "check" and "[allow-unsafe]" in fail:
            assert row["errors"][0]["code"] == "E105", row
        return row

    def both(self, *fail):
        for tool in self.qq, self.seed:
            self.run("check", tool=tool, fail=fail)

    def snapshot(self):
        return [(p.stat().st_mtime_ns, p.read_bytes()) if p.exists() else None for p in (self.doc, self.pin)]


def policy(p):
    # The parent and the dependency's own manifest cannot grant the leaf any rights.
    p.package("leaf", 'read() uint: trust arena { 7 }\n', '[allow-unsafe]\nleaf=["all"]\n')
    p.package("calc", 'import leaf\nvalue() uint: leaf.read()\n', '[deps]\nleaf="1.0.0"\n')
    (p.src / "main.qq").write_text('import calc as c\nmain() uint: trust { c.value() }\n'
                                    'test "pin": assert(c.value()==7)\n')
    (p.src / "calc.qq").write_text("value() uint: 0\n")
    base = 'name="client"\n[allow-unsafe]\ncalc=["all"]\n'
    p.doc.write_text(base)
    deny = ("leaf", "trust", "read", "[allow-unsafe]", "qq.toml")
    before = p.snapshot()
    for cmd in [("add", "--dry-run"), ("get",), ("add", "--allow-effects=mem,trust")]:
        p.run(*cmd, "calc@1.0.0", fail=deny)
        assert before == p.snapshot()
    grant = r'"l\u0065af" = ["tr\u0075st",] # decoded' + "\n"
    p.doc.write_text(base + grant)
    p.run("add", "calc@1.0.0")
    text = p.doc.read_text()
    assert grant in text
    p.run("sync", "--locked", "--allow-effects=pure", fail=("effect_denied",))
    p.run("pkg-verify")
    p.both()
    for tool in p.qq, p.seed:
        subprocess.run([tool, "test", "-t", "interp", "src/main.qq"], check=True,
                       cwd=p.app, env=p.config, capture_output=True, timeout=20)
    p.doc.write_text(text.replace(grant, 'leaf=["mem"]\n'))
    before = p.snapshot()
    for cmd in [("sync","--locked"), ("pkg-verify",), ("tidy",), ("safety",)]:
        p.run(*cmd,fail=deny)
    p.both(*deny)
    assert before == p.snapshot()
    for malformed in ['leaf=["other"]', 'leaf=["trust",,"mem"]', grant+'leaf=[]', '[allow-unsafe]']:
        p.doc.write_text(text.replace(grant,malformed+"\n"))
        p.run("sync","--locked",fail=("allow_unsafe",))
        p.both("allow_unsafe")
    p.doc.write_text(text)
    p.both()
    p.run("rm", "calc")
    assert grant in p.doc.read_text()


def independent(p):
    p.package("calc", 'extern "host" read(x uint) uint uses io\n'
                      '_raw(p *uint) uint: read(p[0])\nvalue() uint: 7\n')
    (p.src / "main.qq").write_text("import calc\nmain() uint: calc.value()\n")
    base = 'name="client"\n[deps]\ncalc="1.0.0"\n[allow-unsafe]\n'
    p.doc.write_text(base + 'calc=["mem"]\n')
    p.run("sync", fail=("calc","extern","read","[allow-unsafe]"))
    assert not p.pin.exists()
    p.doc.write_text(base + 'calc=["extern","mem"]\n')
    p.run("sync")
    p.both()
    p.doc.write_text(base + 'calc=["extern"]\n')
    p.both("calc", "mem", "_raw", "extern", "[allow-unsafe]")
    # Preserve the existing extern grant in the suggested repair.
    for tool in p.qq, p.seed:
        error = p.run("check", tool=tool, fail=("unsafe_policy",))["errors"][0]
        assert 'calc = ["mem", "extern"]' in error["msg"], error


def snapshots(p):
    dep = p.package("calc", 'value() uint: "trust { extern }".len\n')
    (dep / "src/extra.qq").write_text('_unused<T>(x T) T: trust { x }\n')
    base = 'name="client"\n[deps]\ncalc={path="../registry/dist/calc"}\n'
    (p.src / "main.qq").write_text("main() uint: calc.value()\n")
    p.doc.write_text(base)
    deny = ("calc", "trust", "_unused", "[allow-unsafe]")
    p.run("sync", fail=deny)
    p.doc.write_text(base+'[allow-unsafe]\ncalc=["trust"]\n')
    p.run("sync")
    (dep / "src/lib.qq").write_text("changed() uint: 0\n")
    p.both()
    p.doc.write_text(base)
    p.pin.write_text(p.pin.read_text().replace('"mem trust"', '"pure"'))
    p.both(*deny)
    (next((p.cache / "sha256").iterdir()) / "src/extra.qq").write_text("")
    p.both("integrity")


def aliases(p):
    # Two direct names share one physical tree. Neither name grants rights to the other.
    p.package("calc", 'value() uint: 7\n_read(p *uint) uint: p[0]\n')
    base = 'name="client"\n[deps]\n' + "".join(
        f'{n}={{path="../registry/dist/calc"}}\n' for n in ("calc", "clone"))
    base += '[allow-unsafe]\n'
    both = 'calc=["mem"]\nclone=["mem"]\n'
    p.doc.write_text(base + both)
    p.run("sync")
    for granted, denied in (("calc", "clone"), ("clone", "calc")):
        (p.src / "main.qq").write_text(f"import {granted} as a\nimport {denied} as b\n"
                                       "main() uint: a.value()+b.value()\n")
        p.doc.write_text(base + both)
        p.both()
        p.doc.write_text(base + f'{granted}=["mem"]\n')
        p.both(denied, "mem", "_read", "[allow-unsafe]")


def bindings(p):
    # A later package entry must not rename an already queued submodule.
    p.package("calc", "value() uint: 7\n")
    p.package("other", "value() uint: 13\n")
    p.doc.write_text('name="client"\n[deps]\ncalc="1.0.0"\nother="1.0.0"\n')
    p.run("sync")
    for first, last, code in (("calc", "other", 7), ("other", "calc", 13)):
        (p.src / "main.qq").write_text(f"import {first}/lib as a\nimport {first} as b\n"
                                       f"import {last}/lib as c\nmain() uint: lib.value()\n")
        p.both()
        for tool in p.qq, p.seed:
            r = subprocess.run([tool, "run", "-t", "interp", "src/main.qq"], cwd=p.app,
                               env=p.config, capture_output=True, timeout=20)
            assert r.returncode == code and not r.stderr, r


def shadowed(p):
    # Pure callbacks and SDK helpers have no memory effect, even with familiar names.
    p.package("calc", """import std/mem
value() uint: mem.align(7,1)
_apply(load Fn(uint) uint) uint: load(3)
_local() uint:
 load=|x uint| x+1
 load(3)
struct Op: n uint
Op.load(x uint) uint: n+x
Op.apply() uint: load(3)
""")
    p.doc.write_text('name="client"\n["deps"]\ncalc="1.0.0"\n')
    (p.src / "main.qq").write_text("import calc\nmain() uint: calc.value()\n")
    p.run("sync")
    p.both()


def boundaries(p):
    # Dots in quoted metadata and rows in an unrelated array cannot create a grant.
    p.package("calc", "value() uint: trust { 1 }\n")
    (p.src / "main.qq").write_text("import calc\nmain() uint: calc.value()\n")
    before = '"deps.notes"="testing"\nlabels=[\n ["deps"],\n ["allow-unsafe"]\n]\n'
    base = before + '[deps]\ncalc="1.0.0"\n["allow-unsafe.notes"]\ncalc=["all"]\n'
    grant = '["allow-unsafe"]\ncalc=["trust"]\n'
    p.doc.write_text(base + grant)
    p.run("sync")
    p.both()
    p.doc.write_text(base)
    p.both("calc", "trust", "[allow-unsafe]")
    for bad in ('"allow-unsafe".calc=[]', '[package]\nallow-unsafe={}', 'package.allow-unsafe={}'):
        p.doc.write_text(bad + "\n" + base)
        p.both("bad_manifest")


def replay(p, edit):
    for entry in ([], ["src/main.qq"]):
        cmd = [p.qq, "serve", *entry]
        with subprocess.Popen(cmd, cwd=p.app, env=p.config, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                for ok in edit():
                    cold = subprocess.run(cmd, input=b"c\n", cwd=p.app, env=p.config,
                                          capture_output=True, check=True, timeout=10)
                    proc.stdin.write(b"c\n")
                    proc.stdin.flush()
                    assert select.select([proc.stdout], [], [], 10)[0], entry
                    row = proc.stdout.readline()
                    assert row == cold.stdout and json.loads(row)["ok"] == ok, (entry, row, cold)
                assert proc.communicate(timeout=10) == (b"", b"") and proc.returncode == 0
            finally:
                if proc.poll() is None:
                    proc.kill()


def sessions(p):
    # This project has no lock file. Its first path grant arrives in a live session.
    lib = p.app / "lib"
    lib.mkdir()
    (lib / "calc.qq").write_text("value() uint: trust { 7 }\n")
    (p.src / "main.qq").write_text("import calc\nmain() uint: calc.value()\n")
    base = 'name="client"\nsrc_dir="lib"\n'
    dep = base + '[deps]\ncalc={path="lib"}\n'
    grant = dep + '["allow-unsafe"]\ncalc=[\n "trust", # explicit grant\n]\n'
    p.doc.write_text(base)
    before = p.doc.stat()

    def edit():
        for text, ok in ((base, True), (dep, False), (grant, True),
                         (grant.replace("trust", "other"), False), (grant, True),
                         (grant.replace("calc=[", "xalc=["), False), (base, True)):
            p.doc.write_text(text)
            os.utime(p.doc, ns=(before.st_atime_ns, before.st_mtime_ns))
            p.both(*(() if ok else ("allow_unsafe",) if "other" in text else ("[allow-unsafe]",)))
            yield ok
    replay(p, edit)


def shrink(p):
    # Reusing a prefix must discard grants for modules outside the new graph.
    for name in "calc", "other":
        p.package(name, "value() uint: 7\n")
    p.doc.write_text('[deps]\ncalc="1.0.0"\nother="1.0.0"\n')
    p.run("sync")
    src = p.src / "main.qq"
    src.write_text("main() uint: 0\n")

    def edit():
        for names in (["calc", "other"], ["calc"], [], ["other", "calc"], ["other"]):
            imports = "".join(f"import {n}\n" for n in names)
            expr = "+".join(f"{n}.value()" for n in names) or "0"
            src.write_text(f"{imports}main() uint: {expr}\n")
            yield True
    replay(p, edit)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qq", type=Path, default=ROOT/"bin/qq")
    ap.add_argument("--qqc", type=Path, default=ROOT/"target/release/qqc")
    args = ap.parse_args()
    for group in policy, independent, snapshots, aliases, bindings, shadowed, boundaries, sessions, shrink:
        with tempfile.TemporaryDirectory() as d:
            group(Project(Path(d), args.qq.resolve(), args.qqc.resolve()))
        print(group.__name__, "PASS")


if __name__ == "__main__":
    main()
