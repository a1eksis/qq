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


def check_publication(run, work, env):
    """Exercise the real package CLI through deterministic metadata rename failures."""
    if os.name != "posix":
        return
    work.mkdir()
    app, dep = work / "app", work / "unit"
    app.mkdir()
    dep.mkdir()
    (dep / "qq.toml").write_text('name="unit"\nversion="1.0.0"\n')
    (dep / "lib.qq").write_text("value() uint: 1\n")
    project, lock = app / "qq.toml", app / "qq.lock"
    original = b'name="app"\n# retain this comment\n'
    try:
        env["QQ_TEST_PKG_ROOT"] = str(app)
        for prior in (None, b"", b"# empty lock\n"):
            for cmd in ("add", "get"):
                project.write_bytes(original)
                lock.unlink(missing_ok=True)
                if prior is not None:
                    lock.write_bytes(prior)
                env["QQ_TEST_PKG_FAULT"] = "lock"
                result = json.loads(run(cmd, "../unit", "--json", cwd=app, code=1))
                assert result == dict(ok=False, err="rename_fail:" + str(lock)), result
                assert project.read_bytes() == original
                assert lock.read_bytes() == prior if prior is not None else not lock.exists()
                assert not list(app.glob("*.tmp.*"))
        env.pop("QQ_TEST_PKG_FAULT")
        run("add", "../unit", "--json", cwd=app)
        before = [(p.read_bytes(), p.stat().st_mtime_ns) for p in (project, lock)]
        env["QQ_TEST_PKG_FAULT"] = "lock"
        # Identical proposals avoid publication and preserve timestamps.
        run("get", "../unit", "--json", cwd=app)
        assert before == [(p.read_bytes(), p.stat().st_mtime_ns) for p in (project, lock)]
        result = json.loads(run("rm", "unit", "--json", cwd=app, code=1))
        assert result == dict(ok=False, err="rename_fail:" + str(lock)), result
        assert [p.read_bytes() for p in (project, lock)] == [data for data, _ in before]
        assert not list(app.glob("*.tmp.*"))
        env["QQ_TEST_PKG_FAULT"] = "rollback"
        result = json.loads(run("rm", "unit", "--json", cwd=app, code=1))
        assert result == dict(ok=False, err="rename_fail:" + str(lock) + " rollback_fail:" + str(project)), result
        assert "unit" not in project.read_text() and lock.read_bytes() == before[1][0]
        assert not list(app.glob("*.tmp.*"))
    finally:
        env.pop("QQ_TEST_PKG_ROOT", None)
        env.pop("QQ_TEST_PKG_FAULT", None)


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

    # A resolution must cap the aggregate bytes retained from separate indexes.
    registry, indexed_app = work / "index_registry", work / "index_app"
    (registry / "index").mkdir(parents=True)
    indexed_app.mkdir()
    names = [f"p{i:02d}" for i in range(17)]
    manifest = ['name="indexed"', "[deps]"]
    index_bytes = 4 * 1024 * 1024
    for name in names:
        manifest.append(f'{name}="1.0.0"')
        package = registry / "dist" / name
        package.mkdir(parents=True)
        (package / "qq.toml").write_text(f'name="{name}"\nversion="1.0.0"\n')
        (package / "lib.qq").write_text("value() uint: 1\n")
        tail = (f'[[version]]\nnum="1.0.0"\nsource="dir:dist/{name}"\ndeps=[]\n').encode()
        body = b"#" + b"x" * (index_bytes - len(tail) - 2) + b"\n" + tail
        assert len(body) == index_bytes
        (registry / "index" / f"{name}.toml").write_bytes(body)
    (indexed_app / "qq.toml").write_text("\n".join(manifest) + "\n")
    index_env = dict(env, QQ_REGISTRY=registry.as_uri(), QQ_CACHE=str(work / "index_cache"))
    limited = subprocess.run([qq, "sync", "--json"], cwd=indexed_app, env=index_env,
                             capture_output=True, text=True, timeout=30)
    assert limited.returncode == 1 and not limited.stderr, limited
    assert json.loads(limited.stdout) == dict(ok=False, err="resolve_limit_index_bytes"), limited.stdout

    # Per-file manifest caps need a per-resolution retained-byte cap too.
    registry, manifest_app = work / "manifest_registry", work / "manifest_app"
    (registry / "index").mkdir(parents=True)
    manifest_app.mkdir()
    names = [f"m{i:02d}" for i in range(17)]
    manifest = ['name="manifested"', "[deps]"]
    metadata_bytes = 4 * 1024 * 1024
    for name in names:
        manifest.append(f'{name}="1.0.0"')
        package = registry / "dist" / name
        package.mkdir(parents=True)
        tail = f'name="{name}"\nversion="1.0.0"\n'.encode()
        body = b"#" + b"x" * (metadata_bytes - len(tail) - 2) + b"\n" + tail
        assert len(body) == metadata_bytes
        (package / "qq.toml").write_bytes(body)
        (package / "lib.qq").write_text("value() uint: 1\n")
        index = f'[[version]]\nnum="1.0.0"\nsource="dir:dist/{name}"\ndeps=[]\n'
        (registry / "index" / f"{name}.toml").write_text(index)
    (manifest_app / "qq.toml").write_text("\n".join(manifest) + "\n")
    manifest_env = dict(env, QQ_REGISTRY=registry.as_uri(), QQ_CACHE=str(work / "manifest_cache"))
    limited = subprocess.run([qq, "sync", "--json"], cwd=manifest_app, env=manifest_env,
                             capture_output=True, text=True, timeout=30)
    assert limited.returncode == 1 and not limited.stderr, limited
    assert json.loads(limited.stdout) == dict(ok=False, err="resolve_limit_metadata_bytes"), limited.stdout

    # The aggregate allowance must not widen the existing per-file limit.
    name = names[0]
    tail = f'name="{name}"\nversion="1.0.0"\n'.encode()
    body = b"#" + b"x" * (metadata_bytes + 1 - len(tail) - 2) + b"\n" + tail
    assert len(body) == metadata_bytes + 1
    (registry / "dist" / name / "qq.toml").write_bytes(body)
    (manifest_app / "qq.toml").write_text(f'name="single_manifest"\n[deps]\n{name}="1.0.0"\n')
    single_env = dict(manifest_env, QQ_CACHE=str(work / "single_manifest_cache"))
    limited = subprocess.run([qq, "sync", "--json"], cwd=manifest_app, env=single_env,
                             capture_output=True, text=True, timeout=30)
    assert limited.returncode == 1 and not limited.stderr, limited
    assert json.loads(limited.stdout) == dict(ok=False, err="resolve_limit_metadata"), limited.stdout


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    with tempfile.TemporaryDirectory() as temporary:
        check(parser.parse_args().qq.resolve(), Path(temporary))
    print("local package paths and resolver byte limits pass")
