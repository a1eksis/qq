#!/usr/bin/env python3
"""Exercise qq sync manifest diagnostics and local metadata without a registry."""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check_cache_home(qq: Path, root: Path) -> None:
    home, profile, cache = (root / name for name in ("home", "user profile", "cache"))
    windows = os.name == "nt"
    platform_home = profile if windows else Path()
    # Cache selection must work when the optional OS marker is missing or misleading.
    settings = dict(QQ_STD=str(ROOT / "std"), USERPROFILE=str(profile), OS="" if windows else "Windows_NT")
    for variables, expected in (
        ({"QQ_CACHE": str(cache), "HOME": str(home)}, cache),
        ({"HOME": str(home)}, home / ".qq/pkg"),
        ({}, platform_home / ".qq/pkg"),
    ):
        result = subprocess.run([qq, "cache", "dir", "--json"], cwd=root,
                                env=settings | variables, capture_output=True, text=True, timeout=20)
        assert result.returncode == 0 and not result.stderr, result
        directory = Path(json.loads(result.stdout)["dir"])
        assert directory == expected, (variables, directory, expected)


def check(qq: Path, root: Path):
    app, lib = root / "app", root / "lib"
    app.mkdir()
    lib.mkdir()
    project, lock, child = app / "qq.toml", app / "qq.lock", lib / "qq.toml"
    settings = dict(QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))

    def run(*cmd, error=None):
        args = [qq, *cmd, "--json"]
        manifest = project.read_bytes()
        before = lock.read_bytes() if lock.exists() else None
        p = subprocess.run(args, cwd=app, env=settings, capture_output=True, text=True, timeout=20)
        assert p.returncode == int(error is not None) and not p.stderr, (error, p)
        data = json.loads(p.stdout)
        if error:
            assert data == dict(ok=False, err=error), (error, data)
            assert project.read_bytes() == manifest
            assert (lock.read_bytes() if lock.exists() else None) == before
        else:
            assert data["ok"] is True, data
        return data

    for body, error in (
        ('[[[broken toml', 'bad_manifest'),
        ('name = ""', 'bad_name'),
        ('name = "../invalid"', 'bad_name'),
        ('name = true', 'bad_name'),
        ('[name]\nvalue = "app"', 'bad_name'),
        ('version = "1.2.x"', 'bad_version'),
        ('package.version.major = 1', 'bad_version'),
        (r'entry = "main\u0000.qq"', 'bad_escape'),
        ('[package]\nname = "../invalid"', 'bad_name'),
        ('version = "1.2.3-01"', 'bad_version'),
        ('[deps]\nfoo = 123', 'bad_spec:foo'),
        ('[deps]\nfoo = {path=123}', 'bad_spec:foo'),
        ('[deps]\nfoo = ["1.0.0"]', 'bad_spec:foo'),
        ('[deps]\nfoo = {path="../lib", extra=[\n1]}', 'bad_spec:foo'),
        ('[deps.foo]\npath="../lib"', 'bad_manifest'),
        ('[[deps]]\nfoo = "latest"', 'bad_manifest'),
        ('[deps]\n["deps"]', 'dup_deps_section'),
        ('[deps]\nfoo = "latest"\nfoo = "1.2.3"', 'dup_dep:foo'),
        ('[dev-deps]\n["dev-deps"]', 'dup_dev_deps_section'),
        ('[dev-deps]\nfoo = "latest"\n"foo" = "1.2.3"', 'dup_dep:foo'),
    ):
        project.write_text(body + "\n")
        run("sync", error=error)

    (app / "main.qq").write_text("main(): assert(true)\n")
    project.write_text('entry = "main.qq"\n')
    assert run("sync")["n"] == 0
    project.write_text('name = "Demo-App"\nversion = "0.1.0"\nentry = "main.qq"\n')
    assert run("sync")["n"] == 0
    project.write_text('[package]\nname="app"\nversion="1.0.0"\nentry="main.qq"\n[deps]\nlib={path="../lib"}\n')
    (lib / "lib.qq").write_text("value() uint: 42\n")
    child.write_text('name = "lib"\nversion = "1.2.x"\n')
    run("sync", error="bad_version")
    child.write_text('[package]\nname = "lib"\nversion = "1.2.3-rc.1+build.01"\n')
    assert run("sync")["n"] == 1
    assert 'version = "1.2.3-rc.1+build.01"' in lock.read_text()
    assert run("sync", "--locked") == dict(ok=True, n=1, cached=1, fetched=0)
    # rm and add must edit the actual table, even with a table-shaped array item.
    prefix = b'other = [\r\n ["deps"]\r\n]\r\n["deps.extra"]\r\nx = 1\r\n'
    suffix = b'[profile]\r\nfast = true\r\n'
    project.write_bytes(prefix + b'["de\\u0070s"]\r\n"lib" = {path="../lib"} # keep\r\n' + suffix)
    assert run("sync", "--locked")["n"] == 1
    run("rm", "lib")
    assert project.read_bytes() == prefix + suffix
    # Decoded table names select the edited section without changing its spelling.
    head = prefix + b'["dev-de\\u0070s"]\r\n"lib"  = '
    tail = b'  # keep\r\n' + suffix.rstrip()
    project.write_bytes(head + b'{"path"="../moved"}' + tail)
    run("get", "lib=../lib", "--dev")
    assert project.read_bytes() == head + b'{ path = "../lib" }' + tail
    assert run("sync", "--locked")["n"] == 1
    run("rm", "--dev", "lib")
    assert project.read_bytes() == prefix + suffix.rstrip()
    lib.rename(root / "lib\x7f")
    run("add", "lib=path:../lib\x7f")
    assert b'lib\\u007f' in project.read_bytes() and b'lib\\u007f' in lock.read_bytes()
    assert run("sync", "--locked")["n"] == 1
    project.write_text('[package]\nversion = "bad"\n')
    run("sync", error="bad_version")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    with tempfile.TemporaryDirectory(prefix="qq-manifest-") as tmp:
        compiler, root = parser.parse_args().qq.resolve(), Path(tmp)
        check_cache_home(compiler, root)
        check(compiler, root)
    print("PASS qq cache defaults, sync manifest diagnostics and local metadata")
