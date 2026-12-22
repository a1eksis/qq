#!/usr/bin/env python3
"""Compare package API signatures with the compiler's canonical public AST view."""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
API = '''struct Box<T>: value T,_hidden uint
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
'''


def check(qq, work):
    app, lib, home, guard = (work / name for name in ("app", "units", "home", "guard"))
    for directory in (app, lib, home, guard):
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
    (app / "qq.toml").write_text('name="app"\n')
    (lib / "qq.toml").write_text('name="units"\nversion="1.0.0"\n')
    source = lib / "lib.qq"
    source.write_text(API)

    def run(*args):
        result = subprocess.run([qq, *args], cwd=app, env=env, capture_output=True, text=True, timeout=30)
        assert result.returncode == 0 and not result.stderr, (args, result)
        return result.stdout

    before = (app / "qq.toml").read_bytes()
    preview = json.loads(run("add", "../units", "--dry-run", "--json"))
    assert preview["dry"] and (app / "qq.toml").read_bytes() == before
    assert not (app / "qq.lock").exists()
    added, = json.loads(run("get", "../units", "--json"))["pkgs"]
    info = json.loads(run("info", "units", "--json"))
    signatures = info.pop("sigs")
    assert info == added

    canonical = run("sigs", "--pub", "--no-deps", str(source)).splitlines()
    assert canonical[0] == "lib.qq", canonical
    expected = []
    for signature in canonical[1:]:
        if signature.startswith(("struct ", "enum ")):
            kind, body = signature.split(" ", 1)
            signature = kind + " lib." + body
        elif signature.startswith("extern "):
            prefix, body = signature.split('" ', 1)
            signature = prefix + '" lib.' + body
        else:
            signature = "lib." + signature
        expected.append(signature)
    assert sorted(signatures) == sorted(expected), (signatures, expected)
    assert not any("_hidden" in signature or "Private" in signature or "Package" in signature
                   for signature in signatures), signatures
    pin = (app / "qq.lock").read_bytes(), (app / "qq.lock").stat().st_mtime_ns
    assert json.loads(run("sync", "--locked", "--json")) == dict(ok=True, n=1, cached=1, fetched=0)
    assert pin == ((app / "qq.lock").read_bytes(), (app / "qq.lock").stat().st_mtime_ns)
    assert json.loads(run("pkg-verify", "--json")) == dict(ok=True, n=1)
    assert not (work / "guard.log").exists()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    with tempfile.TemporaryDirectory() as temporary:
        check(parser.parse_args().qq.resolve(), Path(temporary))
    print("package API signatures match canonical public AST output")
