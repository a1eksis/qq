#!/usr/bin/env python3
"""Check member-specific dependency chains and replay vendored locks in both compilers."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from test_pkg_mvs import ROOT, V, Project, manifest, package, run


def config(p, cold):
    if not cold:
        return p.config
    # Each command starts independently, even if another one populated a cache.
    base = Path(tempfile.mkdtemp(dir=p.base))
    return dict(p.config, QQ_CACHE=str(base / "cache"), QQ_CACHE_DIR=str(base / "checks"))


def command(p, *args, cwd=None, cold=False, fail=""):
    before = p.snapshot()
    result = run(p.qq, args, cwd or p.app, config(p, cold))
    assert result.returncode == int(bool(fail)) and not result.stderr, result
    row = json.loads(result.stdout)
    assert row["ok"] == (not fail), row
    if fail:
        assert row["err"] == fail, row
    assert before == p.snapshot(), (args, "rewrote manifest or lock")
    return row


def workspace(p):
    package(p.registry, "mid", common=V)
    package(p.registry, "sibling")
    pkgs = p.registry / "pkgs"
    (pkgs / f"mid-{V}/lib.qq").write_text("import common\nvalue() int: common.value()\n")
    (pkgs / f"common-{V}/lib.qq").write_text("value() int: 7\n")
    p.select("ws/app", mid=V)
    ws = p.app.parent
    p.lock = ws / "qq.lock"
    (ws / "qq.toml").write_text('[workspace]\nmembers = ["app", "other"]\n')
    (ws / "other").mkdir()
    (ws / "other/qq.toml").write_text(
        f'name = "other"\n[dev-deps]\ncommon = "{V}"\nsibling = "{V}"\n')
    return ws


def why(p):
    ws = workspace(p)
    # Checkouts can disappear after sync. Explanations use only declarations and pins.
    p.doc.write_text(p.doc.read_text().replace(f'"{V}"', f'{{ path = "../../registry/pkgs/mid-{V}" }}'))
    p.sync(mid=V, common=V, sibling=V)
    p.registry.rename(p.base / "offline")
    p.cache.rename(p.base / "previous")
    expected = {"ok": True, "path": ["mid", "common"]}
    assert command(p, "why", "common", cwd=p.app / "src") == expected
    assert command(p, "why", "common", cwd=ws) == {"ok": True, "path": ["common"]}
    assert command(p, "why", "sibling", cwd=ws / "other") == {"ok": True, "path": ["sibling"]}
    command(p, "why", "sibling", fail="unreachable:sibling")
    command(p, "why", "absent", fail="not_found:absent")
    (ws / "other/qq.toml").write_text('name = "other"\n[dev-deps]\ngone = { path = "../gone" }\n')
    assert command(p, "why", "common") == expected
    result = subprocess.run([p.qq, "why", "common"], cwd=p.app, env=p.config,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0 and result.stdout == "mid -> common\n" and not result.stderr, result


def why_stale_dev_route(p):
    package(p.registry, "dev_anchor", common=V)
    package(p.registry, "runtime", runtime_mid=V)
    package(p.registry, "runtime_mid", common=V, dev_anchor=V)
    p.select("ws/app", dev_anchor=V, runtime=V)
    ws = p.app.parent
    p.lock = ws / "qq.lock"
    (ws / "qq.toml").write_text('[workspace]\nmembers = ["app", "other"]\n')
    other = ws / "other"
    other.mkdir()
    dev = f'[dev-deps]\ndev_anchor = "{V}"\n'
    member = 'name = "other"\n'
    (other / "qq.toml").write_text(member + dev)
    base = p.doc.read_text()
    p.doc.write_text(base + dev)
    p.sync(dev_anchor=V, runtime=V, runtime_mid=V, common=V)
    p.registry.rename(p.base / "offline")
    p.cache.rename(p.base / "previous")

    short = {"ok": True, "path": ["dev_anchor", "common"]}
    alternate = {"ok": True, "path": ["runtime", "runtime_mid", "common"]}
    assert command(p, "why", "common") == short
    stale = dev.replace(f'"{V}"', '"^2.0.0"')
    p.doc.write_text(base + stale)
    assert command(p, "why", "common") == alternate
    assert command(p, "why", "common", cwd=ws) == short
    command(p, "why", "dev_anchor", fail="drift:dev_anchor")
    assert command(p, "why", "dev_anchor", cwd=ws)["path"] == ["dev_anchor"]

    (other / "qq.toml").write_text(member + stale)
    assert command(p, "why", "common", cwd=ws) == alternate
    command(p, "why", "dev_anchor", cwd=ws, fail="drift:dev_anchor")
    command(p, "why", "common", cwd=other, fail="drift:dev_anchor")
    command(p, "why", "runtime_mid", cwd=other, fail="unreachable:runtime_mid")

    (other / "qq.toml").write_text(member + f'[deps]\nruntime = "{V}"\n')
    assert command(p, "why", "dev_anchor", cwd=ws)["path"] == ["runtime", "runtime_mid", "dev_anchor"]
    assert not (other / "qq.lock").exists()


def execute(p, cold=False, drift=False):
    before = p.snapshot()
    for tool in p.qq, p.qqc:
        result = subprocess.run([tool, "run", "-t", "interp", "src/main.qq"], cwd=p.app,
                                env=config(p, cold), text=True, capture_output=True, timeout=30)
        if drift:
            assert result.returncode == 1 and "common" in result.stderr, result
            assert "vendor_drift:common" in result.stderr or "sha_mismatch" in result.stderr, result
        else:
            assert result.returncode == 7 and not result.stdout and not result.stderr, result
    assert before == p.snapshot()


def vendor(p):
    ws = workspace(p)
    p.sync(mid=V, common=V, sibling=V)
    execute(p)
    original = p.doc.read_text()
    p.doc.write_text(manifest("app", V, {"newname": V}))
    command(p, "vendor", fail="not_locked:newname")
    p.doc.write_text(original)
    expected = {"ok": True, "n": 3}
    assert command(p, "vendor") == expected
    dest = ws / "vendor"
    assert {entry.name for entry in dest.iterdir()} == {"mid", "common", "sibling"}
    assert not (p.app / "vendor").exists()

    def snapshot():
        return {path.relative_to(dest): (path.stat().st_mtime_ns, path.read_bytes())
                for path in dest.rglob("*") if path.is_file()}

    files = snapshot()
    p.registry.rename(p.base / "offline")
    p.cache.rename(p.base / "previous")
    execute(p, cold=True)
    assert command(p, "sync", "--locked", cold=True) == dict(expected, cached=3, fetched=0)
    assert command(p, "pkg-verify", cold=True) == expected
    assert command(p, "vendor", cwd=ws, cold=True) == expected
    assert files == snapshot()
    (dest / "common/lib.qq").write_text("value() int: 9\n")
    changed = snapshot()
    execute(p, cold=True, drift=True)
    command(p, "vendor", cold=True, fail="vendor_drift:common")
    assert changed == snapshot()


def shared_pin(p):
    package(p.registry, "mid", common=V)
    p.select("ws/app", mid=V)
    ws = p.app.parent
    (ws / "qq.toml").write_text('[workspace]\nmembers=["app","other"]\n')
    (ws / "other").mkdir()
    (ws / "other/qq.toml").write_text(f'[deps]\nmid="{V}"\n')
    p.lock = ws / "qq.lock"
    p.sync(mid=V, common=V)
    before = p.snapshot()
    for prefix in ("", "common="):
        result = run(p.qq, ["add", prefix + "common@>=1.5.0 <2.0.0"], p.app, p.config)
        assert result.returncode == 1 and json.loads(result.stdout)["err"] == "no_range:common", result
        assert before == p.snapshot()
    command(p, "vendor")
    p.registry.rename(p.base / "offline")
    p.cache.rename(p.base / "previous")
    # Exposing an already reachable package does not require a registry fetch.
    for args in (["--dry-run"], []):
        added = run(p.qq, ["add", f"common@>={V} <2.0.0", *args], p.app, config(p, True))
        assert added.returncode == 0 and not added.stderr, added
        assert json.loads(added.stdout)["pkgs"][0]["ver"] == V, added
        if args:
            assert before == p.snapshot()
    p.expect_lock(mid=V, common=V)


def aliases(p):
    # Named copies can drift independently even when their source hashes match.
    p.select(first=V, second=V)
    source = f'{{path="../registry/pkgs/common-{V}"}}'
    p.doc.write_text(f'[deps]\nfirst={source}\nsecond={source}\n')
    p.sync(first=V, second=V)
    assert command(p, "vendor")["n"] == 2
    (p.app / "vendor/second/lib.qq").write_text("value() int: 9\n")
    command(p, "list", fail="vendor_drift:second")
    command(p, "info", "second", fail="vendor_drift:second")


def workspace_output(p):
    # Build from a member whose local dependency contains the workspace.
    for relative, allowed in (("suite", False), ("ignored/target/suite", True)):
        p.select(f"{relative}/app")
        ws = p.app.parent
        library = ws.parent.parent if allowed else ws
        source = p.app.relative_to(library)
        p.lock = ws / "qq.lock"
        p.config.update(QQ_CACHE=str(p.base / "outside-cache"), QQ_CACHE_DIR=str(p.base / "outside-checks"))
        workspace = '[workspace]\nmembers=["app"]\n'
        if library != ws:
            ws.joinpath("qq.toml").write_text(workspace)
        library.joinpath("qq.toml").write_text(manifest("suite", V, {}, workspace if library == ws else ""))
        (p.app / "src/main.qq").write_text("main() int: 0\n")
        dep = "/".join([".."] * len(source.parts))
        p.doc.write_text(manifest("app", V, {"common": V}) + f'suite={{path="{dep}"}}\n')
        p.sync(common=V, suite=V)
        if not allowed:
            command(p, "vendor", cwd=p.app / "src", fail="vendor_inside_source:suite")
            assert not (ws / "vendor").exists()
        else:
            for _ in range(2):
                assert command(p, "vendor", cwd=p.app / "src") == {"ok": True, "n": 2}
            assert {entry.name for entry in (ws / "vendor").iterdir()} == {"common", "suite"}
        command(p, "sync", "--locked", cwd=p.app / "src")


def cache_output(p):
    p.select()
    p.doc.write_text('[deps]\nunits={path="../units"}\n')
    (p.app / "src/main.qq").write_text("import units\nmain() int: units.value()\n")
    units = p.base / "units"
    units.mkdir()
    (units / "qq.toml").write_text(manifest("units", V, {}))
    (units / "lib.qq").write_text("value() int: 9\n")
    for cache, error in (
        (str(units / ".cache"), "cache_inside_source"),
        (f"{units}/target//../leak", f"not_dir:{(units / 'target').as_posix()}"),
        (f"{units}/.git///./../leak", f"not_dir:{(units / '.git').as_posix()}"),
        ("../units/targeted/cache", "cache_inside_source"),
    ):
        p.config["QQ_CACHE"] = cache
        p.cmd("sync", fail=error)
        assert not (p.app / cache).exists()
    for name in ("target", ".git", "targeted", "leak"):
        assert not (units / name).exists()
    sibling = p.base / "units-sibling"
    p.config["QQ_CACHE"] = f"{sibling}/missing/../cache"
    error = f"not_dir:{(sibling / 'missing').as_posix()}"
    command(p, "cache", "dir", fail=error)
    p.cmd("sync", fail=error)
    assert not sibling.exists()
    (sibling / "anchor").mkdir(parents=True)
    p.config["QQ_CACHE"] = f"{sibling}/anchor//../cache"
    p.sync(units=V)
    assert (sibling / "cache/sha256").is_dir()
    old = p.lock.read_bytes()
    p.config["QQ_CACHE"] = str(units / "target/cache")
    p.sync(units=V)
    assert p.lock.read_bytes() == old
    assert (units / "target/cache/sha256").is_dir()
    p.config["QQ_CACHE"] = f"{units}/target//../leak"
    p.cmd("sync", fail="cache_inside_source")
    assert not (units / "leak").exists()


def cache_pinned(p):
    p.select(common=V)
    p.sync(common=V)
    p.registry.rename(p.base / "offline")
    p.config["QQ_CACHE"] = f"{p.app}/src//../cache"
    p.sync(common=V)
    p.check()
    if os.name != "nt":
        alias = p.base / "linked-cache"
        alias.symlink_to(p.cache, target_is_directory=True)
        p.config["QQ_CACHE"] = str(alias)
        command(p, "sync", fail=f"symlink:{alias}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    for case in why, why_stale_dev_route, vendor, shared_pin, aliases, workspace_output, cache_output, cache_pinned:
        with tempfile.TemporaryDirectory(prefix="qq-vendor-") as d:
            case(Project(Path(d).resolve(), args.qq.resolve(), args.qqc.resolve()))
        print(case.__name__, "PASS")


if __name__ == "__main__":
    main()
