#!/usr/bin/env python3
"""Check live path imports with no shared package cache after initial sync."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def check(qq, qqc, root):
    app, units, scale = (root / name for name in ("app", "units", "scale"))
    for package in (app, units, scale):
        package.mkdir()
    (app / "qq.toml").write_text('name="app"\n[deps]\nunits={path="../units"}\n')
    metadata = units / "qq.toml"
    edge = '[deps]\nscale={path="../scale"}\n'
    metadata.write_text('name="units"\ninfo={rows=[\n [1],\n [2]\n]}\n' + edge)
    # A nested array row is data. The path after it selects the live source tree.
    (scale / "qq.toml").write_text('name="scale"\nlabels=[\n ["one"], # first\n ["two"]\n]\nsrc_dir="code"\n')
    (scale / "code").mkdir()
    (scale / "lib.qq").write_text("factor() int: 17\n")
    (app / "main.qq").write_text("import units\nmain() int: units.value()\n")
    direct, nested = units / "lib.qq", scale / "code/lib.qq"
    direct.write_text("import scale\nvalue() int: scale.factor()\n")
    nested.write_text("factor() int: 7\n")
    cache = root / "packages"
    config = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(cache),
                  QQ_CACHE_DIR=str(root / "checks"), QQ_STD=str(ROOT / "std"))

    def run(*args, code=0):
        result = subprocess.run(args, cwd=app, env=config, text=True, capture_output=True, timeout=30)
        assert result.returncode == code and not result.stderr, result
        return result.stdout

    assert json.loads(run(qq, "sync", "--json"))["n"] == 2
    cache.rename(root / "offline")
    lock = (app / "qq.lock").read_bytes()
    for code in (7, 8, 9):
        if code == 8:
            direct.write_text("import scale\nvalue() int: scale.factor()+1\n")
        if code == 9:
            nested.write_text("factor() int: 8\n")
        for tool in qq, qqc:
            run(tool, "run", "-t", "interp", "main.qq", code=code)
        assert not cache.exists() and (app / "qq.lock").read_bytes() == lock

    # Only dependency specs must fit on one line. A literal backslash is valid text.
    metadata.write_text(r'description="\\u0000"' + "\n" + edge)
    for tool in qq, qqc:
        run(tool, "run", "-t", "interp", "main.qq", code=9)
    for body, error in (
        ('[package]\ndescription="\\u0000"\n' + edge, "bad_escape"),
        ('[deps]\nscale={path="../scale", label="""\nexample"""}\n', "bad_spec:scale"),
    ):
        metadata.write_text(body)
        for tool in qq, qqc:
            report = json.loads(run(tool, "check", "--json", "main.qq", code=1))
            assert not report["ok"] and error in report["errors"][0]["msg"], report
        assert not cache.exists() and (app / "qq.lock").read_bytes() == lock


def member_edits(qq, qqc, base):
    # Changing units also changes the bytes of its containing bridge tree.
    ws = base / "suite"
    app, bridge = ws / "app", ws / "bridge"
    units = bridge / "modules/units"
    for project in app, bridge, units, ws / "blue", ws / "green":
        (project / "src").mkdir(parents=True)
    (ws / "qq.toml").write_text('[workspace]\nmembers=["app","bridge","bridge/modules/units"]\n')
    (app / "qq.toml").write_text('name="app"\n[deps]\nbridge={path="../bridge"}\n')
    (app / "src/main.qq").write_text("import bridge\nmain() int: bridge.value()\n")
    (bridge / "qq.toml").write_text('name="bridge"\n[deps]\nunits={path="modules/units"}\n')
    (bridge / "src/lib.qq").write_text("import units\nvalue() int: units.value()\n")
    manifest, lock = units / "qq.toml", ws / "qq.lock"
    manifest.write_text('name="units"\n')
    (units / "src/lib.qq").write_text("value() int: 7\n")
    for name, number in (("blue", 11), ("green", 12)):
        (ws / name / "qq.toml").write_text(f'name="{name}"\n')
        (ws / name / "src/lib.qq").write_text(f"value() int: {number}\n")
    config = dict(os.environ, QQ_CACHE=str(base / "cache"), QQ_CACHE_DIR=str(base / "checks"),
                  QQ_STD=str(ROOT / "std"))

    def run(*args, cwd=units, error=""):
        p = subprocess.run([qq, *args, "--json"], cwd=cwd, env=config,
                           text=True, capture_output=True, timeout=30)
        assert p.returncode == int(bool(error)) and not p.stderr, p
        row = json.loads(p.stdout)
        assert row.get("err", "") == error, row
        return row

    def snapshot():
        return manifest.read_bytes(), lock.read_bytes()

    def verified(count):
        before = snapshot()
        for command in [("sync", "--locked"), ("pkg-verify",), ("sync",)]:
            assert run(*command)["n"] == count
        for compiler in qq, qqc:
            p = subprocess.run([compiler, "run", "-t", "interp"], cwd=app, env=config,
                               text=True, capture_output=True, timeout=30)
            assert p.returncode == 7 and not p.stderr, p
        assert snapshot() == before

    assert run("sync")["n"] == 2
    original = snapshot()
    for target in (units, app):
        for flags in (["--dry-run"], []):
            run("add", os.path.relpath(target, units), *flags, error="cycle")
            assert snapshot() == original
    for name in ("blue", "green"):
        before = snapshot()
        args = ["add", os.path.relpath(ws / name, units / "src"), "--as", "codec"]
        dry = run(*args, "--dry-run", cwd=units / "src")
        assert snapshot() == before
        assert run(*args, cwd=units / "src")["pkgs"] == dry["pkgs"]
        assert run("why", "codec", cwd=app)["path"] == ["bridge", "units", "codec"]
        assert f'path:{name}' in lock.read_text()
        verified(3)
    run("rm", "codec")
    verified(2)
    assert snapshot() == original

    # Only units can use its test dependency, even though app reaches units.
    for cmd, name in (("add", "blue"), ("get", "green")):
        before = snapshot()
        args = [cmd, "--dev", os.path.relpath(ws / name, units / "src"), "--as", "codec"]
        dry = run(*args, "--dry-run", cwd=units / "src")
        assert dry["dry"] and snapshot() == before
        assert run(*args, cwd=units / "src")["pkgs"] == dry["pkgs"]
        assert f'path:{name}' in lock.read_text()
        assert run("why", "codec")["path"] == ["codec"]
        run("why", "codec", cwd=app, error="unreachable:codec")
        verified(3)

    before = snapshot()
    run("rm", "codec", error="not_found:codec")
    run("add", "--dev", "codec=../../../green", "codec=../../../blue", error="dup_dep:codec")
    assert snapshot() == before
    run("add", "codec=../../../green")
    shared = snapshot()
    run("get", "--dev", "codec=../../../blue", error="drift:codec")
    assert snapshot() == shared
    run("rm", "codec", "--dev")
    assert "[dev-deps]" not in manifest.read_text()
    assert run("why", "codec", cwd=app)["path"] == ["bridge", "units", "codec"]
    verified(3)
    run("rm", "codec")
    assert snapshot() == original


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-live-path-") as folder:
        check(args.qq.resolve(), args.qqc.resolve(), Path(folder))
    with tempfile.TemporaryDirectory(prefix="qq-member-edits-") as folder:
        member_edits(args.qq.resolve(), args.qqc.resolve(), Path(folder))
    print("PASS both compilers see live sources and coherent workspace member edits")
