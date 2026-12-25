#!/usr/bin/env python3
"""Check package effect discovery in tests, defaults, imports and builtins."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run(qq: Path, source: str, allow: str = "pure", extra: tuple[str, ...] = ()):
    with tempfile.TemporaryDirectory(prefix="qq-pkg-audit-") as td:
        root = Path(td)
        app = root / "app"
        pkg = root / "fixture"
        app.mkdir()
        pkg.mkdir()
        (app / "qq.toml").write_text('name="app"\n[deps]\nfixture={path="../fixture"}\n')
        (pkg / "qq.toml").write_text('name="fixture"\nversion="1.0.0"\n')
        (pkg / "lib.qq").write_text(source)
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"),
                   QQ_STD=str((ROOT / "std").resolve()))
        args = [qq, "add", "fixture=path:../fixture", "--allow-effects", allow, *extra, "--json"]
        result = subprocess.run(args, cwd=app, env=env, text=True, capture_output=True, timeout=30)
        assert not result.stderr, (args, result.stderr)
        return result.returncode, json.loads(result.stdout)


def _denied(old: Path | None, new: Path, source: str, effect: str = "io", old_missed: bool = True):
    if old is not None and old_missed:
        old_rc, old_data = _run(old, source)
        assert old_rc == 0 and old_data["pkgs"][0]["uses"] == "pure", (old_rc, old_data)
    new_rc, new_data = _run(new, source)
    assert new_rc == 1 and new_data["err"] == "fixture effect_denied:" + effect, (new_rc, new_data)


def _pure(old: Path | None, new: Path, source: str):
    bins = (old, new) if old is not None else (new,)
    for qq in bins:
        rc, data = _run(qq, source)
        assert rc == 0 and data["pkgs"][0]["uses"] == "pure", (qq, rc, data)


def _allowed(new: Path, source: str, allow: str, expected: str | None = None):
    rc, data = _run(new, source, allow)
    want = expected if expected is not None else allow.replace(",", " ")
    assert rc == 0 and data["pkgs"][0]["uses"] == want, (rc, data)


def _command_surface(new: Path):
    with tempfile.TemporaryDirectory(prefix="qq-pkg-audit-commands-") as td:
        root = Path(td)
        app = root / "app"
        pkg = root / "fixture"
        app.mkdir()
        pkg.mkdir()
        (app / "qq.toml").write_text('name="app"\n[deps]\nfixture={path="../fixture"}\n')
        (pkg / "qq.toml").write_text('name="fixture"\nversion="1.0.0"\n')
        (pkg / "lib.qq").write_text('_private() int: sys_hash_seed()\n')
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"),
                   QQ_STD=str((ROOT / "std").resolve()))
        def call(*args: str):
            result = subprocess.run([new, *args, "--json"], cwd=app, env=env,
                                    text=True, capture_output=True, timeout=30)
            assert not result.stderr, (args, result.stderr)
            return result.returncode, json.loads(result.stdout)
        rc, data = call("add", "fixture=path:../fixture", "--allow-effects", "io")
        assert rc == 0 and data["pkgs"][0]["uses"] == "io", data
        rc, data = call("info", "fixture")
        assert rc == 0 and data["uses"] == "io", data
        for args in (("sync", "--locked", "--allow-effects", "io"), ("pkg-verify",)):
            rc, data = call(*args)
            assert rc == 0 and data.get("ok") is True, (args, rc, data)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--old", type=Path, default=None)
    args = parser.parse_args()
    old = args.old.resolve() if args.old is not None else None
    new = args.qq.resolve()
    _denied(old, new, 'import std/os as host\ntest "command": _=host.exec(["echo"])\n')
    _denied(old, new, 'import std/time\ntest "clock": _=time.now()\n')
    _denied(old, new, 'test "seed": _=sys_hash_seed()\n')
    _denied(old, new, 'test "clock": _=sys_clock_ms(true)\n')
    _denied(old, new, 'import std/time: since_boot\ntest "boot": _=since_boot()?\n')
    _denied(old, new, 'import std/time\ntest "clock": _=time.unix_ms_i64()?\n')
    _denied(old, new, 'import std/time\nprobe(ms uint = time.unix_ms()) uint: ms\n')
    _denied(old, new, 'import std/time: now\ntest "clock": _=now()\n')
    _denied(old, new, 'import std/time.*\ntest "clock": _=now()\n')
    _denied(old, new, 'import std/str.*\nimport std/time.*\ntest "clock": _=now()\n')
    _denied(old, new, 'import std/rand\ntest "random":\n b byte[1]\n rand.fill_random(b[..])?\n')
    _denied(old, new, 'import std/glob\ntest "walk": _=glob.walk(".","*")?\n')
    _denied(old, new, 'import std/map\ntest "map": _=map.str_new()\n')
    _denied(old, new, 'import std/owned_map\ntest "owned": _=owned_map.new<uint>()\n')
    _denied(old, new, 'import std/collections\ntest "set": _=collections.str_set()\n')
    _denied(old, new, 'import std/http\ntest "http": _=http.get("127.0.0.1",80,"/",64)?\n', "io net")
    _denied(old, new, 'import std/os as host\ntest "fnval":\n f=host.exec\n _=f(["echo"])\n')
    _denied(old, new, 'import std/time: now\ntest "fnval":\n f=now\n _=f()\n')
    _denied(old, new, 'import std/str.*\nimport std/os.*\ntest "multi_wild": _=exec(["echo"])\n', old_missed=False)
    _denied(old, new, 'import std/os as host\nf() { g=host.exec; _=g(["echo"]) }\n', old_missed=False)
    _denied(old, new, 'import std/os: exec\nf() { g=exec; _=g(["echo"]) }\n', old_missed=False)
    _pure(old, new, 'import std/time\ntest "pure": _=time.from_ms(3)\n')
    _pure(old, new, 'import std/rand\ntest "pure": _=rand.rng(7)\n')
    _pure(old, new, 'import std/glob\ntest "pure": _=glob.is_match("a","a")\n')
    _pure(old, new, 'import std/map\ntest "pure": _=map.str_new_fast()\n')
    _pure(old, new, 'import std/owned_map\ntest "pure": _=owned_map.new_keyed<uint>(1,2)\n')
    _pure(old, new, 'import std/http\nimport std/str\ntest "pure":\n b=str.buf_new()\n _=http.parse_req_buf(b,64)?\n')
    _allowed(new, 'import std/time\ntest "clock": _=time.sleep_ms(0)\n', "sync")
    _allowed(new, 'import std/os as host\ntest "command": _=host.exec(["echo"])\n', "io")
    _allowed(new, 'import std/http\ntest "http": _=http.get("127.0.0.1",80,"/",64)?\n', "io,net")
    _command_surface(new)
    print("PASS package effects in tests, defaults, aliases, selective and wildcard imports")


if __name__ == "__main__":
    main()
