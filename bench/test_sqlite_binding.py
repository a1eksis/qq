#!/usr/bin/env python3
"""Exercise local and vendored SQLite clients through native and sanitised C11 builds."""

import argparse
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import tempfile
import tomllib
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = "sqlite: commit and rollback passed, Ada=42, empty text, rows=2"

BOUNDARIES = r'''import sqlite
import std/math

const _PATH="qq.sqlite"

_error(path str,cmd sqlite.Command) str uses alloc io:
 _=sqlite.query(path,cmd) catch {
  bad_path: return "bad_path"
  open_failed: return "open_failed"
  bad_sql: return "bad_sql"
  prepare_failed: return "prepare_failed"
  bad_args: return "bad_args"
  bad_text: return "bad_text"
  wrong_mode: return "wrong_mode"
  _: return "other"
 }
 "success"

_reject(sql str) str uses alloc io: _error(_PATH,sqlite.Command{=sql})

_control(sql str) bool uses alloc io:
 writes=[sqlite.Command{sql="UPDATE qq_item SET amount=-1"},sqlite.Command{=sql}]
 sqlite.transaction(_PATH,writes) !wrong_mode: return true !_: return false
 false

_deferred() bool uses alloc io:
 writes=[
  sqlite.Command{sql="UPDATE qq_item SET amount=13"},
  sqlite.Command{sql="CREATE TABLE qq_ref(name TEXT REFERENCES qq_item(name) DEFERRABLE INITIALLY DEFERRED)"},
  sqlite.Command{sql="INSERT INTO qq_ref VALUES ('missing')"}
 ]
 sqlite.transaction(_PATH,writes) !commit_failed: return true !_: return false
 false

_bad_path(path str) bool uses alloc io:
 writes=[sqlite.Command{sql="CREATE TABLE t(id INTEGER)"}]
 sqlite.transaction(path,writes) !bad_path: return true !_: return false
 false

_storage() bool uses alloc io:
 data byte[4]=[255,0,1,128]
 args=[sqlite.Param.blob(data[..]),sqlite.Param.blob(data[..0]),sqlite.Param.real(-3.125)]
 writes=[
  sqlite.Command{sql="CREATE TABLE qq_data(raw BLOB, empty BLOB, score REAL)"},
  sqlite.Command{sql="INSERT INTO qq_data VALUES (?1, ?2, ?3)" args=args}
 ]
 sqlite.transaction(_PATH,writes) !_: return false
 rows=sqlite.query(_PATH,sqlite.Command{sql="SELECT raw,empty,score,NULL FROM qq_data UNION ALL SELECT zeroblob(1024),X'',1.5,NULL"}) !_: return false
 defer: rows.close()
 raw=rows.blob(0,0) else return false
 empty=rows.blob(0,1) else return false
 zeros=rows.blob(1,0) else return false
 if raw as str!="\xff\x00\x01\x80"||empty.len!=0||zeros.len!=1024||zeros[1023]!=0: return false
 if rows.real(0,2)!=-3.125||rows.real(1,2)!=1.5||rows.integer(0,2)!=none: return false
 if rows.blob(0,3)!=none||rows.real(0,3)!=none||rows.kind(0,3)!=sqlite.Kind.null: return false
 rows.text(0,0)==none&&rows.kind(0,1)==sqlite.Kind.blob&&rows.real(0,0)==none

main() i32 uses alloc io:
 args=[sqlite.Param.text("café\x00tea"),sqlite.Param.integer(-4294967297),sqlite.Param.null]
 rows=sqlite.query(_PATH,sqlite.Command{sql="SELECT ?1, ?2, ?3 UNION ALL SELECT '', 11, NULL" args=args}) !_: return 1
 defer: rows.close()
 if rows.len()!=2||rows.width()!=3: return 2
 if rows.text(0,0)!="café\x00tea"||rows.integer(0,1)!=-4294967297||rows.kind(0,2)!=sqlite.Kind.null: return 3
 if rows.text(1,0)!=""||rows.integer(1,1)!=11: return 4
 if rows.integer(0,0)!=none||rows.text(0,1)!=none||rows.text(0,2)!=none: return 5
 if rows.kind(0,3)!=none||rows.text(2,0)!=none||rows.integer(~0,1)!=none: return 6
 empty=sqlite.query(_PATH,sqlite.Command{sql="SELECT 1 WHERE 0"}) !_: return 7
 defer: empty.close()
 if empty.len()!=0||empty.width()!=1||empty.integer(0,0)!=none: return 8
 if _reject("SELECT 'valid' UNION ALL SELECT CAST(X'FF' AS TEXT)")!="bad_text": return 9
 if !_storage(): return 10
 nan=[sqlite.Param.real(math.nan())]
 if _error(_PATH,sqlite.Command{sql="SELECT ?1" args=nan})!="bad_args": return 11
 if _reject("SELECT ?1")!="bad_args": return 12
 if _reject("SELECT 1\x00")!="bad_sql"||_reject("SELECT 1; SELECT 2")!="bad_sql": return 13
 if _reject("SELECT 7; -- trailing comment")!="success": return 14
 if _reject("SELECT 7; /* trailing comment */")!="success"||_reject("SELECT 7; /*")!="success": return 15
 if _reject("SELECT 7;\x0c")!="success"||_reject("SELECT 7; /* comment */\x0c")!="success": return 16
 if _reject("SELECT 7; -- x\rSELECT 8")!="success": return 17
 if _reject("SELECT 7; -- x\nSELECT 8")!="bad_sql": return 18
 if _reject("SELECT 7; ; -- empty statements\n; /* done */ ;")!="success": return 32
 if _reject("SELECT 7; \xef\xbb\xbf")!="success": return 33
 if _reject("SELECT 7; ; \xef\xbb\xbfSELECT 8")!="bad_sql": return 34
 if _reject("SELECT 7; \x0b")!="success": return 35
 if _reject("SELECT 7; \x0bSELECT 8")!="bad_sql": return 36
 if _reject("SELECT FROM")!="prepare_failed": return 19
 if _reject("DELETE FROM qq_item")!="wrong_mode"||!_control("COMMIT; -- trailing comment"): return 20
 if _error("bad\x00path",sqlite.Command{sql="SELECT 1"})!="bad_path": return 21
 if _error("missing/qq.sqlite",sqlite.Command{sql="SELECT 1"})!="open_failed": return 22
 invalid byte[1]=[255]
 bad=[sqlite.Param.text(invalid[..] as str)]
 if _error(_PATH,sqlite.Command{sql="SELECT ?1" args=bad})!="bad_text": return 23
 if _reject("ROLLBACK")!="wrong_mode"||_reject("ATTACH 'missing/db' AS extra")!="wrong_mode": return 24
 if !_deferred(): return 25
 if !_bad_path("")||!_bad_path(":memory:")||!_bad_path("file:tmp?mode=memory"): return 26
 if !_control("INSERT INTO qq_item VALUES ('Eve', 9) RETURNING name"): return 27
 many=sqlite.query(_PATH,sqlite.Command{sql="WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<512) SELECT printf('%04d',x) FROM n ORDER BY x"}) !_: return 28
 defer: many.close()
 if many.len()!=512||many.text(0,0)!="0001"||many.text(511,0)!="0512": return 29
 mode=sqlite.query(_PATH,sqlite.Command{sql="SELECT journal_mode FROM pragma_journal_mode"}) !_: return 37
 defer: mode.close()
 if mode.len()!=1||mode.text(0,0)==none: return 38
 if !_control("/* blocked before prepare */ ATTACH DATABASE 'attached.sqlite' AS aux")||!_control("DETACH DATABASE main"): return 30
 if !_control("\xef\xbb\xbfATTACH DATABASE 'attached.sqlite' AS aux"): return 31
 0
'''


def run(args, cwd, expected=0, env=None):
    proc = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=60)
    if proc.returncode != expected:
        lines = (proc.stdout + proc.stderr).splitlines()
        detail = lines[:6] + (["..."] if len(lines) > 12 else []) + lines[6:][-6:]
        command = " ".join(map(str, args[:4]))
        raise AssertionError(f"{command} returned {proc.returncode}\n" + "\n".join(detail))
    return proc


def verify_database(project, storage):
    path = (project / "qq.sqlite").as_uri()
    with closing(sqlite3.connect(path + "?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='qq_ref'").fetchone()
        rows = db.execute("SELECT name, amount FROM qq_item ORDER BY name").fetchall()
        assert rows == [("", 0), ("Ada", 42)], rows
        if storage:
            assert db.execute("SELECT * FROM qq_data").fetchall() == [(b"\xff\x00\x01\x80", b"", -3.125)]


def check_private_handles(qq, project, env):
    probe = project / "src" / "probe.qq"
    blob = ('rows=sqlite.query(":memory:",sqlite.Command{sql="SELECT zeroblob(1)"}) !_: return 1\n'
            ' view=rows.blob(0,0) else return 2\n ')
    probes = [
        ('_=sqlite._connect(":memory:",2)', "E113"),
        ("_=sqlite._statement(0 as *byte,sqlite.Command{})", "E113"),
        ("_=sqlite._step(0 as *byte)", "E113"),
        ('rows=sqlite.query(":memory:",sqlite.Command{sql="SELECT 1"}) !_: return 1\n _=rows._cells.len', "E113"),
        ('rows=sqlite.query(":memory:",sqlite.Command{sql="SELECT \'x\'"}) !_: return 1\n'
         ' view=rows.text(0,0) else return 2\n drop_val(&rows)\n puts(view)', "E130"),
        ('rows=sqlite.query(":memory:",sqlite.Command{sql="SELECT \'x\'"}) !_: return 1\n'
         ' view=rows.text(0,0) else return 2\n rows.close()\n puts(view)', "E130"),
        (blob + "drop_val(&rows)\n _=view[0]", "E130"),
        (blob + "view[0]=7", "E114"),
    ]
    for body, code in probes:
        probe.write_text(f"import sqlite\nmain() int uses alloc io mem:\n {body}\n 0\n")
        rejected = run([qq, "check", "--dead", "src/probe.qq"], project, expected=1, env=env)
        output = rejected.stdout + rejected.stderr
        assert code in output, (body, output)
    probe.unlink()


def make_client(path, dependency, source):
    (path / "src").mkdir(parents=True)
    (path / "qq.toml").write_text(
        'name = "client"\nversion = "0.1.0"\nentry = "src/main.qq"\n'
        f'[deps]\nsqlite = {dependency}\n'
        '[allow-unsafe]\nsqlite = ["trust", "mem", "extern"]\n'
    )
    (path / "src/main.qq").write_text(source)
    return path


def build_native(compiler, project, out, env):
    run([compiler, "build", "-t", "native", "-O2", "-o", out, "src/main.qq"], project, env=env)


def check_abi(cc, generated, sources, flags, project):
    aliases = {symbol: name for name, symbol in re.findall(
        r'\b((?:qqx_|qq_ext)\d+)\([^\n;]*\)\s+QQ_SYM\("(\w+)"\);',
        generated.read_text(encoding="utf-8"),
    ) if symbol.startswith(("sqlite3_", "qq_sqlite_"))}
    assert "sqlite3_step" in aliases, aliases
    checked = generated.with_suffix(".abi.c")
    checked.write_text(
        f'#include "{generated.name}"\n#include <sqlite3.h>\n'
        + "".join(f'#include {json.dumps(source.as_posix(), ensure_ascii=False)}\n' for source in sources)
        + "".join(
            f'_Static_assert(__builtin_types_compatible_p(__typeof__(&{name}), '
            f'__typeof__(&{symbol})), "{symbol} C signature");\n'
            for symbol, name in aliases.items()
        ), encoding="utf-8",
    )
    run([cc, "-std=c11", "-fsyntax-only", *flags, checked], project)


def check_vendored(qq, compilers, package, version, env):
    root = package.parent
    registry = root / "registry"
    (registry / "index").mkdir(parents=True)
    (registry / "index/sqlite.toml").write_text(
        f'[[version]]\nnum = "{version}"\nsource = "dir:sqlite"\ndeps = []\n'
    )
    source = (package / "README.md").read_text().split("```qq\n", 1)[1].split("```", 1)[0]
    client = make_client(root / "offline", json.dumps(version), source)
    package.rename(registry / "sqlite")
    config = dict(env, QQ_REGISTRY=registry.as_uri())
    run([qq, "sync"], client, env=config)
    run([qq, "vendor"], client, env=config)
    registry.rename(root / "unavailable")
    # Each compiler must get the source and native link settings from vendor alone.
    for compiler, target in compilers:
        cold = dict(config, QQ_CACHE=str(root / f"cache-{target}"), QQ_CACHE_DIR=str(root / f"checks-{target}"))
        out = root / f"vendored-{target}"
        build_native(compiler, client, out, cold)
        result = run([out], root / target, env=cold)
        assert result.stdout.strip() == "42", result.stdout


def check(qq: Path, seed: Path | None = None, cc: str | None = None):
    pkg_config = shutil.which("pkg-config") or shutil.which("pkgconf")
    cc = cc or shutil.which("cc") or shutil.which("clang")
    if not pkg_config or not cc:
        print("SKIP SQLite binding test requires pkg-config and a C compiler")
        return False
    if subprocess.run([pkg_config, "--exists", "sqlite3"], check=False).returncode:
        print("SKIP SQLite binding test requires the sqlite3 pkg-config package")
        return False
    with tempfile.TemporaryDirectory(prefix="qq-sqlite-") as tmp:
        root = Path(tmp)
        package = root / "sqlite"
        shutil.copytree(ROOT / "examples" / "sqlite", package)
        client = make_client(root / "client", '{ path = "../sqlite" }', BOUNDARIES)
        env = dict(
            os.environ,
            QQ_HOME=str(root / "home"),
            QQ_CACHE=str(root / "cache"),
            QQ_CACHE_DIR=str(root / "checks"),
            QQ_STD=os.environ.get("QQ_STD", str(ROOT / "std")),
        )
        manifest = tomllib.loads((package / "qq.toml").read_text())
        link = manifest["link"]
        packages = link["pkg_config"]
        assert packages == ["sqlite3"], packages
        assert link["pkg_config_headers"] == packages, link
        sources = [package / path for path in link["c_sources"]]
        cflags = shlex.split(run([pkg_config, "--cflags", *packages], package).stdout)
        libs = shlex.split(run([pkg_config, "--libs", *packages], package).stdout)
        run([qq, "sync"], client, env=env)
        verified = run([qq, "pkg-verify", "--json"], client, env=env)
        assert json.loads(verified.stdout) == {"ok": True, "n": 1}, verified.stdout
        run([qq, "check", "--dead", "--warn-leaks", "src/main.qq"], client, env=env)
        safety = json.loads(run([qq, "safety", "--json", "src/main.qq"], client, env=env).stdout)
        assert safety["ok"] and safety["extern"] == 18, safety
        native, = safety["native_link"]
        assert native["package"] == "sqlite" and native["c_sources"] == link["c_sources"], native
        assert safety["root_extern"] == safety["root_unsafe_blocks"] == safety["root_uses_mem"] == 0, safety
        assert safety["ownership_errors"] == safety["possible_leaks"] == 0, safety
        san_env = dict(env, ASAN_OPTIONS="detect_leaks=1:halt_on_error=1", UBSAN_OPTIONS="halt_on_error=1")
        compilers = [(qq, "native")]
        if seed:
            compilers.append((seed, "seed"))
        for compiler, _ in compilers:
            check_private_handles(compiler, client, env)
        for name, project in (("demo", package), ("boundaries", client)):
            builds = {}
            for compiler, target in compilers:
                out = root / f"{name}-{target}"
                build_native(compiler, project, out, env)
                builds[target] = (out, env)
            c_src = root / f"{name}.c"
            run([qq, "build", "-t", "c11", "-o", c_src, "src/main.qq"], project, env=env)
            if name == "boundaries":
                check_abi(cc, c_src, sources, cflags, project)
                if seed:
                    seed_src = root / "seed-boundaries.c"
                    run([seed, "build", "-t", "c11", "-o", seed_src, "src/main.qq"], project, env=env)
                    check_abi(cc, seed_src, sources, cflags, project)
            san = root / f"{name}-sanitized"
            run([
                cc, "-std=c11", "-O1", "-g", "-fno-strict-aliasing",
                "-ffp-contract=off", "-Werror", "-Wno-unused-variable",
                "-Wno-unused-function", "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer", *cflags, c_src, *sources, "-pthread", "-lm",
                *libs, "-o", san,
            ], project)
            builds["sanitized"] = (san, san_env)
            for target, (executable, config) in builds.items():
                workdir = root / target
                workdir.mkdir(exist_ok=True)
                result = run([executable], workdir, env=config)
                if name == "demo":
                    assert EXPECTED in result.stdout, result.stdout
                    path = workdir / "qq.sqlite"
                    before = path.read_bytes()
                    run([executable], workdir, expected=7, env=config)
                    assert path.read_bytes() == before
                else:
                    assert not (workdir / "attached.sqlite").exists()
                verify_database(workdir, name == "boundaries")
        check_vendored(qq, compilers, package, manifest["version"], env)
    return True


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq")
    parser.add_argument("--seed", type=Path, help="also build and run with the Stage 0 compiler")
    parser.add_argument("--cc", help="C compiler for the exact signatures and sanitizer checks")
    args = parser.parse_args()
    if check(args.qq.resolve(), args.seed.resolve() if args.seed else None, args.cc):
        print("PASS SQLite demo, local client, exact C11 signatures, sanitizers and offline vendored client")
