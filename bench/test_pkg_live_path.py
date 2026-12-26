#!/usr/bin/env python3
"""Check live path imports with no shared package cache after initial sync."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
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


def cache_symlinks(qq, base):
    if os.name == "nt":
        return
    app, dep = base / "app", base / "dep"
    app.mkdir(); dep.mkdir()
    (app / "qq.toml").write_text('name="app"\n[deps]\ndep={path="../dep"}\n')
    (dep / "qq.toml").write_text('name="dep"\n')
    (dep / "lib.qq").write_text("value() int: 1\n")
    for kind in ("root", "parent", "sha256", "double_slash"):
        case = base / kind; case.mkdir()
        target = case / "real"; target.mkdir()
        share_link = None
        if kind == "root":
            cache = case / "cache"; cache.symlink_to(target, target_is_directory=True)
        elif kind == "parent":
            linked = case / "linked"; linked.symlink_to(target, target_is_directory=True)
            cache = linked / "cache"
        elif kind == "sha256":
            cache = case / "cache"; cache.mkdir()
            (cache / "sha256").symlink_to(target, target_is_directory=True)
        else:
            (target / "cache").mkdir()
            share_link = Path("/tmp") / f"qq-cache-share-{base.name}"
            share_link.symlink_to(target, target_is_directory=True)
            cache = Path(f"//tmp/{share_link.name}/cache")
        env = dict(os.environ, QQ_CACHE=str(cache), QQ_HOME=str(case / "home"),
                   QQ_STD=str(ROOT / "std"), QQ_CACHE_DIR=str(case / "checks"))
        for args in (("cache", "ls", "--json"), ("cache", "clean", "--json"), ("sync", "--json")):
            p = subprocess.run([qq, *args], cwd=app, env=env, text=True, capture_output=True, timeout=30)
            assert p.returncode == 1 and not p.stderr, (kind, args, p)
            result = json.loads(p.stdout)
            assert result.get("err", "").startswith("symlink:"), (kind, args, result)
        remaining = list(target.iterdir())
        clean = not remaining or (kind == "double_slash" and [p.name for p in remaining] == ["cache"] and not list((target / "cache").iterdir()))
        assert not (app / "qq.lock").exists() and clean, kind
        if share_link is not None:
            share_link.unlink()


def cache_drive_relative(qq, base):
    if os.name != "nt":
        return
    drive = Path.cwd().drive
    if len(drive) != 2 or drive[1] != ":":
        return
    app, dep = base / "app", base / "dep"
    app.mkdir(); dep.mkdir()
    (app / "qq.toml").write_text('name="app"\n[deps]\ndep={path="../dep"}\n')
    (dep / "qq.toml").write_text('name="dep"\n')
    (dep / "lib.qq").write_text("value() int: 1\n")
    env = dict(os.environ, QQ_CACHE=f"{drive}relative-cache", QQ_HOME=str(base / "home"),
               QQ_STD=str(ROOT / "std"), QQ_CACHE_DIR=str(base / "checks"))
    for args in (("cache", "ls", "--json"), ("cache", "clean", "--json"), ("sync", "--json")):
        p = subprocess.run([qq, *args], cwd=app, env=env, text=True, capture_output=True, timeout=30)
        assert p.returncode == 1 and not p.stderr, (args, p)
        result = json.loads(p.stdout)
        assert result.get("err", "").startswith("cache_ambiguous_path:"), (args, result)
    assert not (app / "qq.lock").exists()


def registry_cache_fixture(base):
    registry = base / "registry"
    package = registry / "pkgs/dep-1.0.0"
    app = base / "app"
    (registry / "index").mkdir(parents=True)
    (package / "src").mkdir(parents=True)
    (app / "src").mkdir(parents=True)
    (package / "qq.toml").write_text('name="dep"\nversion="1.0.0"\nsrc="src"\n')
    (package / "src/lib.qq").write_text("value() int: 42\n")
    (registry / "index/dep.toml").write_text(
        '[[version]]\nnum="1.0.0"\nsource="dir:pkgs/dep-1.0.0"\n'
    )
    (app / "qq.toml").write_text('name="app"\n[deps]\ndep="1.0.0"\n')
    (app / "src/main.qq").write_text("import dep\nmain() int: dep.value()\n")
    cache = base / "storage/cache"
    config = dict(os.environ, QQ_CACHE=str(cache), QQ_HOME=str(base / "home"),
                  QQ_STD=str(ROOT / "std"), QQ_REGISTRY=registry.as_uri(), QQ_NO_CACHE="1")
    return app, cache, config


def cache_path_rejections(qq, qqc, base):
    if os.name == "nt" and len(Path.cwd().drive) != 2:
        return
    app, cache, setup = registry_cache_fixture(base)
    storage = cache.parent
    synced = subprocess.run([qq, "sync", "--json"], cwd=app, env=setup,
                            text=True, capture_output=True, timeout=30)
    assert synced.returncode == 0 and not synced.stderr, synced
    bad_paths = []
    if os.name != "nt":
        alias = base / "linked"
        alias.symlink_to(storage, target_is_directory=True)
        bad_paths.append((str(alias / "cache"), "symlink:"))
        missing = base / "missing-cache-parent"
        bad_paths.append((str(missing / ".." / "storage" / "cache"), "not_dir:"))
    if os.name == "nt":
        bad_paths.append((Path.cwd().drive + "relative-cache", "cache_ambiguous_path:"))
    for cache_path, error in bad_paths:
        env = dict(setup, QQ_CACHE=cache_path)
        for compiler in qq, qqc:
            checked = subprocess.run([compiler, "check", "--json", "src/main.qq"], cwd=app,
                                     env=env, text=True, capture_output=True, timeout=30)
            output = checked.stdout + checked.stderr
            assert checked.returncode == 1 and error in output, (compiler, cache_path, checked)


def cache_macos_alias(qq, qqc):
    if sys.platform != "darwin":
        return
    ls = ("cache", "ls", "--json")
    clean = ("cache", "clean", "--json")
    sync = ("sync", "--json")
    check_package = ("check", "--json", "src/main.qq")

    for root, alias in (("/tmp", "/tmp"), ("/var", "/var/tmp")):
        with tempfile.TemporaryDirectory(prefix="qq-cache-alias-", dir=f"/private{alias}") as folder:
            physical = Path(folder)
            app, cache, env = registry_cache_fixture(physical)
            env["QQ_CACHE"] = f"{alias}/{physical.name}/{cache.relative_to(physical)}"

            def run(compiler, args, config=env):
                return subprocess.run([compiler, *args], cwd=app, env=config, text=True,
                                      capture_output=True, timeout=30)

            for args in (ls, sync):
                result = run(qq, args)
                assert result.returncode == 0 and not result.stderr, result
            for compiler in qq, qqc:
                checked = run(compiler, check_package)
                assert checked.returncode == 0 and json.loads(checked.stdout)["ok"], checked
                # Keep the bare aliases read-only and leave existing system caches alone.
                if not os.path.lexists(f"/private{root}/sha256"):
                    for spelling in (root, "/" + root):
                        missing = run(compiler, check_package, dict(env, QQ_CACHE=spelling))
                        assert missing.returncode == 1, missing
                        assert "cache_missing" in missing.stdout + missing.stderr, missing

            cleaned = run(qq, clean)
            assert cleaned.returncode == 0 and not cleaned.stderr, cleaned
            if root != "/tmp":
                continue
            outside = physical / "outside"
            outside.mkdir()
            linked = physical / "linked"
            linked.symlink_to(outside, target_is_directory=True)
            bad_env = dict(env, QQ_CACHE=f"{alias}/{physical.name}/linked/cache")
            for args in (ls, clean, sync):
                rejected = run(qq, args, bad_env)
                assert rejected.returncode == 1 and not rejected.stderr, rejected
                assert json.loads(rejected.stdout).get("err", "").startswith("symlink:"), rejected
            for compiler in qq, qqc:
                rejected = run(compiler, check_package, bad_env)
                assert rejected.returncode == 1, rejected
                assert "symlink:" in rejected.stdout + rejected.stderr, rejected
            assert not list(outside.iterdir())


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


def shared_import_order(sync, compilers, base, depth):
    workspace = base / "workspace"
    app = workspace / "app"
    leaf = base / "leaf"
    parents = ("alpha", "zeta") if depth == 1 else ("alpha", "eta", "zeta")
    (app / "src").mkdir(parents=True)
    (leaf / "src").mkdir(parents=True)
    (workspace / "qq.toml").write_text('[workspace]\nmembers = ["app"]\n')
    (app / "qq.toml").write_text(
        'name = "app"\n[deps]\nalpha = { path = "../../alpha" }\n[dev-deps]\n' +
        "".join(f'{name} = {{ path = "../../{name}" }}\n' for name in parents[1:])
    )

    def package(name, dependency=""):
        folder = base / name
        (folder / "src").mkdir(parents=True)
        text = f'name = "{name}"\n'
        if dependency:
            text += f'[deps]\n{dependency} = {{ path = "../{dependency}" }}\n'
        (folder / "qq.toml").write_text(text)
        (folder / "src/lib.qq").write_text("value() int: 5\n")

    for name in parents:
        intermediate = "leaf"
        if depth == 2:
            intermediate = f"{name}_middle"
            package(intermediate, "leaf")
        package(name, intermediate)
    zeta = base / "zeta"
    manifest = (zeta / "qq.toml").read_text()
    (leaf / "qq.toml").write_text('name = "leaf"\n')
    (leaf / "src/lib.qq").write_text("value() int: 7\n")
    (app / "src/zeta.qq").write_text("value() int: 100\n")
    target = app / "src/order_test.qq"
    config = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_HOME=str(base / "home"),
                  QQ_CACHE=str(base / "cache"), QQ_NO_CACHE="1")

    def run(tool, *args):
        return subprocess.run([tool, *args], cwd=app, env=config,
                              capture_output=True, text=True, timeout=30)

    synced = run(sync, "sync", "--json")
    assert synced.returncode == 0 and json.loads(synced.stdout)["n"] == depth * len(parents) + 1, synced
    lock = workspace / "qq.lock"
    saved = lock.read_bytes()

    def check_imports(imports, expr, error=""):
        target.write_text("".join(f"import {name}\n" for name in imports) +
                          f'test "shared leaf": assert({expr})\n')
        for tool in compilers:
            result = run(tool, "test", "-t", "interp", "--json", "src/order_test.qq")
            assert result.returncode == int(bool(error)), (depth, imports, result)
            if error:
                assert error in result.stderr, (depth, imports, result)
            else:
                assert json.loads(result.stdout)["passed"] == 1, (depth, imports, result)
        assert lock.read_bytes() == saved and not (app / "qq.lock").exists()

    orders = (("zeta", "leaf"), ("leaf", "zeta"))
    for imports in orders:
        check_imports(imports, "leaf.value() + zeta.value() == 12")
    (base / "alpha").rename(base / "offline")
    for imports in orders:
        check_imports(imports, "leaf.value() + zeta.value() == 12")
    check_imports(("zeta",), "leaf.value() + zeta.value() == 12")
    check_imports((), "leaf.value() == 7", "drift:alpha")
    check_imports(("leaf",), "leaf.value() == 7", "drift:alpha")
    for imports in (('"./zeta"', "leaf"), ("leaf", '"./zeta"')):
        check_imports(imports, "leaf.value() + zeta.value() == 107", "drift:alpha")
    release = app / "src/main.qq"
    release.write_text("import leaf\nimport zeta\nmain() int: leaf.value() + zeta.value()\n")
    for tool in compilers:
        result = run(tool, "run", "-t", "interp", "src/main.qq")
        assert result.returncode == 1 and "drift:alpha" in result.stderr, result
    (app / "src/zeta").mkdir()
    (app / "src/zeta/sub.qq").write_text("value() int: 100\n")
    check_imports(("leaf", '"zeta/sub" as sub'), "leaf.value() + sub.value() == 107", "drift:alpha")
    (zeta / "src/sub.qq").write_text("value() int: 5\n")
    for imports in (("leaf", '"zeta/sub" as sub'), ('"zeta/sub" as sub', "leaf")):
        check_imports(imports, "leaf.value() + sub.value() == 12")
    (zeta / "qq.toml").write_text('src = "occupied"\n' + manifest)
    (zeta / "occupied").write_text("file, not a directory\n")
    check_imports(("leaf", "zeta"), "leaf.value() == 7", "drift:alpha")
    check_imports(("zeta", "leaf"), "leaf.value() == 7", "not_dir:")
    (zeta / "qq.toml").write_text(manifest)
    if depth == 2:
        (base / "eta_middle/qq.toml").write_text('name = "eta_middle"\n')
        for imports in (("leaf", "eta", "zeta"), ("leaf", "zeta", "eta")):
            check_imports(imports, "leaf.value() + eta.value() + zeta.value() == 17")
        check_imports(("leaf", "eta"), "leaf.value() == 7", "drift:alpha")
        if os.name != "nt":
            middle = base / "zeta_middle"
            (middle / "src").rename(middle / "saved")
            (middle / "src").symlink_to(middle / "absent", target_is_directory=True)
            check_imports(("leaf", "zeta"), "leaf.value() == 7", "drift:alpha")
    print(f"PASS shared live imports at path depth {depth}")


def shared_import_policy(qq, qqc, base):
    workspace = base / "workspace"
    app = workspace / "app"
    alpha, zeta, leaf = (base / name for name in ("alpha", "zeta", "leaf"))
    for project in (app, alpha, zeta, leaf):
        (project / "src").mkdir(parents=True)
    (workspace / "qq.toml").write_text('[workspace]\nmembers = ["app"]\n')
    manifest = app / "qq.toml"
    deps = ('name = "app"\n[deps]\nalpha = { path = "../../alpha" }\n'
            'zeta = { path = "../../zeta" }\n')
    owner_grant = '[allow-unsafe]\nzeta = ["mem"]\n'
    leaf_grant = '[allow-unsafe]\nleaf = ["mem"]\n'
    manifest.write_text(deps + owner_grant)
    for parent in (alpha, zeta):
        (parent / "qq.toml").write_text(f'name = "{parent.name}"\n[deps]\nleaf = {{ path = "../leaf" }}\n')
        (parent / "src/lib.qq").write_text("value() int: 5\n")
    (leaf / "qq.toml").write_text('name = "leaf"\n')
    (leaf / "src/lib.qq").write_text("pub import std/mem: cmp\nvalue() int: 7\n")
    (zeta / "src/leaf.qq").write_text("cmp(a,b *byte,n uint) int: 0\n")
    dormant = zeta / "src/unused.qq"
    pinned = "import leaf: cmp\n_read(a,b *byte) int: cmp(a,b,1)\n"
    dormant.write_text(pinned)
    target = app / "src/main.qq"
    target.write_text("import zeta\nmain() int: zeta.value()\n")
    config = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_HOME=str(base / "home"),
                  QQ_CACHE=str(base / "cache"), QQ_NO_CACHE="1")

    def run(tool, *args):
        return subprocess.run([tool, *args, "--json"], cwd=app, env=config,
                              capture_output=True, text=True, timeout=30)

    synced = run(qq, "sync")
    assert synced.returncode == 0 and json.loads(synced.stdout)["n"] == 3, synced
    lock = workspace / "qq.lock"
    saved = lock.read_bytes()
    alpha.rename(base / "alpha-offline")
    (base / "cache").rename(base / "cache-offline")
    local = pinned.replace("import leaf", 'import "./leaf"')
    for grant, source, denied in ((owner_grant, pinned, False), ("", pinned, True),
                                  (leaf_grant, pinned, True), ("", local, False)):
        manifest.write_text(deps + grant)
        dormant.write_text(source)
        # The dormant check opens the pinned leaf itself in the first layout.
        for imports in (("zeta",), ("zeta", "leaf"), ("leaf", "zeta")):
            target.write_text("".join(f"import {name}\n" for name in imports) +
                              "main() int: zeta.value()\n")
            for tool in qq, qqc:
                result = run(tool, "check", "src/main.qq")
                assert result.returncode == int(denied), (imports, result)
                report = json.loads(result.stdout)
                if denied:
                    diag = report["errors"][0]
                    assert diag["code"] == "E105", (imports, result)
                    assert all(s in diag["msg"] for s in ("zeta", "'mem'", "_read")), result
                else:
                    assert report["ok"], (imports, result)
            assert lock.read_bytes() == saved and not (base / "cache").exists()
    print("PASS package policy follows the loaded live routes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-live-path-") as folder:
        check(args.qq.resolve(), args.qqc.resolve(), Path(folder))
    with tempfile.TemporaryDirectory(prefix="qq-member-edits-") as folder:
        member_edits(args.qq.resolve(), args.qqc.resolve(), Path(folder))
    for depth in (1, 2):
        with tempfile.TemporaryDirectory(prefix="qq-shared-live-import-order-") as folder:
            shared_import_order(args.qq.resolve(), (args.qq.resolve(), args.qqc.resolve()), Path(folder), depth)
    with tempfile.TemporaryDirectory(prefix="qq-live-policy-route-") as folder:
        shared_import_policy(args.qq.resolve(), args.qqc.resolve(), Path(folder))
    with tempfile.TemporaryDirectory(prefix="qq-cache-links-") as folder:
        cache_symlinks(args.qq.resolve(), Path(folder))
    with tempfile.TemporaryDirectory(prefix="qq-cache-drive-relative-") as folder:
        cache_drive_relative(args.qq.resolve(), Path(folder))
    with tempfile.TemporaryDirectory(prefix="qq-cache-path-rejections-") as folder:
        cache_path_rejections(args.qq.resolve(), args.qqc.resolve(), Path(folder))
    cache_macos_alias(args.qq.resolve(), args.qqc.resolve())
    print("PASS both compilers see live sources and coherent workspace member edits")
