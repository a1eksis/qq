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
                      '_raw(x uint) uint: read(x)\nvalue() uint: 7\n')
    (p.src / "main.qq").write_text("import calc\nmain() uint: calc.value()\n")
    base = 'name="client"\n[deps]\ncalc="1.0.0"\n[allow-unsafe]\n'
    p.doc.write_text(base + 'calc=["mem"]\n')
    p.run("sync", fail=("calc","extern","read","[allow-unsafe]"))
    assert not p.pin.exists()
    p.doc.write_text(base + 'calc=["extern","mem"]\n')
    p.run("sync")
    p.both()
    p.doc.write_text(base + 'calc=["extern"]\n')
    deny = ("calc", "mem", "_raw", "extern", "[allow-unsafe]")
    p.run("sync", "--locked", fail=deny)
    p.both(*deny)
    # Preserve the existing extern grant in the suggested repair.
    for tool in p.qq, p.seed:
        error = p.run("check", tool=tool, fail=("unsafe_policy",))["errors"][0]
        assert 'calc = ["mem", "extern"]' in error["msg"], error


def mmio(p):
    p.package("leaf", "pulse() uses mmio: asm_u32(0xd503201f)\n")
    p.package("calc", "import leaf\nrun() uses mmio: leaf.pulse()\n", '[deps]\nleaf="1.0.0"\n')
    (p.src / "main.qq").write_text("import calc\nmain() uses mmio: calc.run()\n")
    base = 'name="client"\n[deps]\ncalc="1.0.0"\n'
    p.doc.write_text(base + '[allow-unsafe]\ncalc=["all"]\nleaf=["all"]\n')
    p.run("sync")
    p.doc.write_text(base)
    deny = ("mmio", "allow-unsafe")
    p.run("sync", fail=deny)
    p.run("pkg-verify", fail=deny)
    p.both(*deny)
    p.doc.write_text(base + '[allow-unsafe]\nleaf=["mmio"]\n')
    p.both("calc", *deny)
    p.doc.write_text(base + '[allow-unsafe]\ncalc=["mem"]\nleaf=["mem"]\n')
    p.both(*deny)
    for tool in p.qq, p.seed:
        error = p.run("check", tool=tool, fail=deny)["errors"][0]["msg"]
        assert 'calc = ["mem", "mmio"]' in error, error
    p.doc.write_text(base + '[allow-unsafe]\ncalc=["mmio"]\n')
    p.both("leaf", *deny)
    p.doc.write_text(base + '[allow-unsafe]\ncalc=["mmio"]\nleaf=["mmio"]\n')
    p.run("sync")
    p.run("pkg-verify")
    p.both()
    p.doc.write_text(base + '[allow-unsafe]\ncalc=["all"]\nleaf=["all"]\n')
    p.both()


def snapshots(p):
    dep = p.package("calc", 'value() uint: "trust { extern }".len\n')
    extra = dep / "src/extra.qq"
    dirty = '_unused<T>(x T) T: trust { x }\n'
    clean = dirty.replace('trust { x }', 'x'.ljust(11))
    extra.write_text(dirty)
    base = 'name="client"\n[deps]\ncalc={path="../registry/dist/calc"}\n'
    (p.src / "main.qq").write_text("import calc\nmain() uint: calc.value()\n")
    p.doc.write_text(base)
    deny = ("calc", "trust", "_unused", "[allow-unsafe]")
    p.run("sync", fail=deny)
    grant = '[allow-unsafe]\ncalc=["trust"]\n'
    p.doc.write_text(base + grant)
    p.run("sync")
    pin = p.pin.read_bytes()
    (dep / "src/lib.qq").write_text("changed() uint: 0\n")
    p.both("E108", "value")
    p.run("sync", "--locked", fail=("drift:calc",))
    (dep / "src/lib.qq").write_text("value() uint: 8\n")
    p.doc.write_text(base)
    before = extra.stat()

    def edit():
        # Recheck the loaded path's unused modules even if the lock and timestamps match.
        for text in (clean, dirty, clean):
            extra.write_text(text)
            os.utime(extra, ns=(before.st_atime_ns, before.st_mtime_ns))
            p.both(*(() if text == clean else deny))
            yield text == clean
    replay(p, edit)
    assert p.pin.read_bytes() == pin

    # With no manifest path, use the pinned copy, including its unused modules.
    p.doc.write_text('name="client"\n')
    p.pin.write_text(p.pin.read_text().replace('"mem trust"', '"pure"'))
    p.both(*deny)
    (next((p.cache / "sha256").iterdir()) / "src/extra.qq").write_text("")
    p.both("integrity")


def aliases(p):
    # Two direct names share one physical tree. Neither name grants rights to the other.
    dep = p.package("calc", "import sub/parts\nvalue() uint: parts.read()\n")
    sub = dep / "src/sub"
    sub.mkdir()
    (sub / "parts.qq").write_text("read() uint: 7\n_read(p *uint) uint: p[0]\n")
    base = ('name="client"\n[deps]\ncalc={path="../registry/dist/calc"}\n'
            'clone={path="../registry/./dist/calc/."}\n[allow-unsafe]\n')
    both = 'calc=["mem"]\nclone=["mem"]\n'
    p.doc.write_text(base + both)
    p.run("sync")
    for granted, denied in (("calc", "clone"), ("clone", "calc")):
        (p.src / "main.qq").write_text(f"import {granted} as a\nimport {denied} as b\n"
                                       "main() uint: a.value()+b.value()\n")
        p.doc.write_text(base + both)
        p.both()
        p.doc.write_text(base + f'{granted}=["mem"]\n')
        deny = (denied, "mem", "_read", "[allow-unsafe]")
        p.both(*deny)
        # A second CLI root can name the same file before its package import is parsed.
        for tool in p.qq, p.seed:
            p.run("check", "src/main.qq", "../registry/dist/calc/src/sub/parts.qq", tool=tool, fail=deny)
        (p.src / "main.qq").write_text(f"import {granted} as a\nmain() uint: a.value()\n")
        for entry in (sub / "parts.qq", dep / "src/lib.qq"):
            for path in (entry, os.path.relpath(entry, p.app)):
                for tool in p.qq, p.seed:
                    p.run("check", "src/main.qq", path, tool=tool)


def source_tree(p):
    dep = p.package("calc", "value() uint: 7\n")
    main = p.src / "main.qq"
    main.write_text("import calc\nmain() uint: calc.value()\n")
    base = 'name="client"\n[deps]\ncalc={path="../registry/dist/calc"}\n'
    p.doc.write_text(base + '[allow-unsafe]\ncalc=["all"]\n')
    p.run("sync")
    pin = p.pin.read_bytes()
    root = dep / "src"
    unused = root / "unused.qq"
    unused.write_bytes(b"\xff")
    p.both("E001", "bad_utf8:unused.qq")
    unused.unlink()
    # Ignored directories never contribute importable package files, even by name.
    (root / "target").mkdir()
    (root / "target/added.qq").write_text("value() uint: 1\n")
    (root / "target.qq").write_text("value() uint: 2\n")
    main.write_text("import calc/target\nmain() uint: target.value()\n")
    p.both()
    main.write_text("import calc/target/added\nmain() uint: added.value()\n")
    p.both("E108", "target/added")
    main.write_text("import calc\nmain() uint: calc.value()\n")
    (root / "lib.qq").write_text("import target/added\nvalue() uint: added.value()\n")
    p.both("E108", "target/added")
    assert pin == p.pin.read_bytes()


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


def memory(p):
    # Keep each operation isolated so a single finding cannot mask another.
    public = "value() uint: 7\n"
    src = p.package("calc", public) / "src"
    (p.src / "main.qq").write_text("import calc\nmain() uint: calc.value()\n")
    base = 'name="client"\n[deps]\ncalc={path="../registry/dist/calc"}\n'
    grant = base + '[allow-unsafe]\ncalc=["mem"]\n'
    for imports, body in (
        ("import std/math.*\n", "_copy(dst,src *byte): memcpy(dst,src,1)\n"),
        ("", "_read(p *uint) uint: p[0]\n"),
        ("", "_tuple(p,q *uint) uint:\n p,n=(q,1)\n p[0]+n\n"),
        ("struct Read: p *uint\n", "Read._peek(i uint) uint: p[i]\n"),
        ("struct Read: p *uint\n", "_peek(r Read) uint:\n with r\n p[0]\n"),
        ("import std/mem\nstruct Row: mem int\n",
         "_after(r Row,ok bool,a,b *byte) int:\n if ok { with r; return mem }\n mem.cmp(a,b,1)\n"),
        ("import std/time\nstruct Row: p *uint\n", "_later(use t time.Instant,use r Row) uint: p[0]\n"),
        ("struct Copy: n uint\n", "Copy._transfer(dst,src *byte): memcpy(dst,src,1)\n"),
        ("", "_window(p const *uint) uint: p[..1].len\n"),
        ("import std/mem\n", "_cmp(a,b *byte) int: mem.cmp(a,b,1)\n"),
        ("import std/sort as s\n", "_sort(p *uint): s.sort_u64(p,1)\n"),
    ):
        name, args = body.split("(", 1)
        generic = imports + name + "<T>(x T," + args
        for template in (False, True):
            # Only lib is imported and no generic is instantiated.
            (src / "lib.qq").write_text((generic if template else "") + public)
            (src / "unused.qq").write_text("" if template else imports + body)
            p.doc.write_text(grant)
            p.run("sync")
            p.doc.write_text(base)
            deny = ("calc", "'mem'", name, "[allow-unsafe]")
            p.run("sync", "--locked", fail=deny)
            p.both(*deny)
            p.doc.write_text(grant)
            p.both()
            p.pin.unlink()


def shadowed(p):
    # Pure callbacks and SDK helpers have no memory effect, even with familiar names.
    p.package("calc", """import std/mem
import std/vec as v
value() uint: mem.align(7,1)
_vec(p const *v.Vec<uint>) uint: p[0]
_buf(p *Buf) byte: p[0]
_get<uint>(p *uint) byte: p[0]
_generic(p *v.Vec<byte>) byte: _get(p)
_scopes(v uint,k bool) uint:
 if k { p *uint=&v; _=p }
 p=[v]
 p[0]
_array(p [1]uint) uint: p[0]
_slice(p []uint) uint: p[0]
_shadow(memcpy Fn(uint) uint) uint: memcpy(3)
struct Compare: n int
Compare.cmp(a,b,n uint) int: self.n
_receiver(mem Compare) int: mem.cmp(0,0,0)
struct Hooks: load fn(uint) uint, mem Compare
_identity(n uint) uint: n
mut hooks=Hooks{_identity,Compare{0}}
mut typed Hooks={_identity,Compare{0}}
_global(k bool) uint uses state:
 if k { with typed; return load(1) }
 with hooks
 load(3)
_scoped(arg Hooks) uint:
 with arg
 _=mem.cmp(0,0,0)
 load(7)
enum Ev: Empty, Present(Compare)
_present(e Ev) int:
 match e {
  .Present(mem): return mem.cmp(0,0,0)
  .Empty: return 0
 }
_option(t ?Compare) int:
 if false: return 1
 elif mem=t: return mem.cmp(0,0,0)
 0
_tuple(p const *uint,s []uint) uint:
 f=|t []uint| { p,n=(t,1); p[0]+n }
 f(s)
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


def member_policy(p):
    # A shared lock does not give the root or another member authority over this application.
    p.package("leaf", "read() uint: trust arena { 7 }\n")
    p.package("calc", "import leaf\nvalue() uint: leaf.read()\n", '[deps]\nleaf="1.0.0"\n')
    p.package("plain", "value() uint: 1\n")
    workspace = '[workspace]\nmembers=["a","b"]\n'
    grant = '[allow-unsafe]\nleaf=["trust"]\n'
    deps = '[deps]\ncalc="1.0.0"\n'
    dev = '[dev-deps]\nleaf="1.0.0"\n'
    for name in ("a", "b"):
        (p.app / name / "src").mkdir(parents=True)
    first = p.app / "a/qq.toml"
    other = p.app / "b/qq.toml"
    first.write_text('name="a"\n' + deps + grant)
    other.write_text('name="b"\n[allow-unsafe]\nleaf=[]\n')
    p.doc.write_text(workspace)
    p.run("sync")
    # Only b lacks trust. Keep its existing mem grant in the suggested edit.
    p.doc.write_text(workspace + grant)
    other.write_text('name="b"\n' + dev + '[allow-unsafe]\nleaf=["mem"]\n')
    before = p.snapshot()
    for args in (("sync", "--locked"), ("pkg-verify",), ("add", "plain@1.0.0")):
        row = p.run(*args, fail=("unsafe_policy", "b/qq.toml"))
        assert 'leaf = ["trust", "mem"]' in row["err"], row
        assert before == p.snapshot()
    other.write_text('name="b"\n' + dev + grant)
    p.run("sync", "--locked")
    # The removed dependency no longer needs a grant in a. The dev edge in b remains.
    first.write_text('name="a"\n' + deps)
    p.app = first.parent
    p.run("rm", "calc")
    assert 'name = "leaf"' in p.pin.read_text() and 'name = "calc"' not in p.pin.read_text()
    p.run("sync", "--locked")


def wildcard_import_builtin_policy(p):
    # Wildcard non-std imports must not silence builtin effects, while explicit
    # named imports and std exports with other effects keep their resolved behavior.
    dep = p.package("calc", "import helper.*\nvalue() uint: 7\n_pulse<T>(x T): asm_u32(0xd503201f)\n")
    (dep / "src/helper.qq").write_text("")
    (p.src / "main.qq").write_text("import calc\nmain() uint: calc.value()\n")
    base = 'name="client"\n[deps]\ncalc={path="../registry/dist/calc"}\n'
    p.doc.write_text(base + '[allow-unsafe]\ncalc=["all"]\n')
    p.run("sync")
    p.doc.write_text(base)
    deny_mmio = ("calc", "mmio", "_pulse", "[allow-unsafe]")
    p.run("sync", "--locked", fail=deny_mmio)
    p.run("pkg-verify", fail=deny_mmio)
    p.both(*deny_mmio)
    p.pin.unlink()
    (dep / "src/lib.qq").write_text("import helper.*\nvalue() uint: 7\n_read<T>(p *uint, x T) uint: load(p)\n")
    p.doc.write_text(base + '[allow-unsafe]\ncalc=["all"]\n')
    p.run("sync")
    p.doc.write_text(base)
    deny_mem = ("calc", "mem", "_read", "[allow-unsafe]")
    p.run("sync", "--locked", fail=deny_mem)
    p.run("pkg-verify", fail=deny_mem)
    p.both(*deny_mem)
    p.pin.unlink()
    (dep / "src/helper.qq").write_text("load(x uint) uint: x\n")
    (dep / "src/lib.qq").write_text("import helper: load\nvalue() uint: load(7)\n")
    p.run("sync")
    p.run("pkg-verify")
    p.both()
    # A std export that shadows a builtin name with a different effect keeps parity.
    p.pin.unlink()
    custom_std = p.base / "custom_std"
    custom_std.mkdir()
    (custom_std / "custom.qq").write_text("asm_u32(x word) uses mem:\n p=x as *byte\n _=load(p)\n")
    prev_std = p.config["QQ_STD"]
    p.config["QQ_STD"] = str(custom_std)
    try:
        (dep / "src/lib.qq").write_text("import std/custom.*\nvalue() uint uses mem:\n asm_u32(1)\n 7\n")
        (p.src / "main.qq").write_text("import calc\nmain() uint uses mem: calc.value()\n")
        p.doc.write_text(base + '[allow-unsafe]\ncalc=["all"]\n')
        p.run("sync")
        p.doc.write_text(base + '[allow-unsafe]\ncalc=["mem"]\n')
        p.run("sync", "--locked")
        p.run("pkg-verify")
        p.both()
    finally:
        p.config["QQ_STD"] = prev_std


def forwarded(p):
    src = p.package("calc", "value() uint: 7\n") / "src"
    bridge = p.package("bridge", "pub import std/mem: cmp\n") / "src"
    (src.parent / "qq.toml").write_text('name="calc"\nversion="1.0.0"\n[deps]\nbridge={path="../bridge"}\n')
    (p.src / "main.qq").write_text("import calc\nmain() uint: calc.value()\n")
    base = 'name="client"\n[deps]\ncalc={path="../registry/dist/calc"}\n'
    grant = base + '[allow-unsafe]\ncalc=["mem"]\n'
    deny = ("calc", "'mem'", "_read", "[allow-unsafe]")
    # Check a dormant generic and a separate module reached only by package policy.
    for active in (True, False):
        template = "import bridge: cmp\n_read<T>(x T,a,b *byte) int: cmp(a,b,1)\n"
        (src / "lib.qq").write_text((template if active else "") + "value() uint: 7\n")
        (src / "unused.qq").write_text("" if active else "_read(a,b *byte) int: bridge.cmp(a,b,1)\n")
        p.doc.write_text(grant)
        p.run("sync")
        p.both()
        before = p.snapshot()
        p.run("sync", "--locked", "--allow-effects=pure", fail=("calc", "effect_denied:mem"))
        assert before == p.snapshot()
        p.doc.write_text(base + '[allow-unsafe]\nbridge=["mem"]\n')
        p.both(*deny)
        p.run("sync", "--locked", fail=deny)
        p.run("pkg-verify", fail=deny)
        p.pin.unlink()
    (bridge / "lib.qq").write_text("pub import std/mem: align\ncmp(a,b *byte,n uint) int: 1\n")
    p.doc.write_text(base)
    p.run("sync")
    p.run("sync", "--locked", "--allow-effects=pure")
    p.both()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qq", type=Path, default=ROOT/"bin/qq")
    ap.add_argument("--qqc", type=Path, default=ROOT/"target/release/qqc")
    args = ap.parse_args()
    for group in policy, forwarded, member_policy, independent, mmio, wildcard_import_builtin_policy, snapshots, aliases, source_tree, bindings, memory, shadowed, boundaries, sessions, shrink:
        with tempfile.TemporaryDirectory() as d:
            group(Project(Path(d), args.qq.resolve(), args.qqc.resolve()))
        print(group.__name__, "PASS")


if __name__ == "__main__":
    main()
