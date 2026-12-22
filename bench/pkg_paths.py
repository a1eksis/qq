#!/usr/bin/env python3
"""Check local package identity across equivalent paths, lock drift and aliases."""
import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check(qq, work):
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    with tempfile.TemporaryDirectory() as temporary:
        check(parser.parse_args().qq.resolve(), Path(temporary))
    print("local package paths preserve identity, pins and drift checks")
