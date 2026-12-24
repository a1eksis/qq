#!/usr/bin/env python3
"""Regression tests for fail-closed `qq pkg-verify` integrity and lockfile checks."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run(qq: Path, cwd: Path, env: dict[str, str], *args: str):
    r = subprocess.run([str(qq), *args], cwd=cwd, env=env, text=True, capture_output=True, timeout=30)
    return r.returncode, r.stdout, r.stderr


def _run_json(qq: Path, cwd: Path, env: dict[str, str], *args: str):
    rc, out, err = _run(qq, cwd, env, *args, "--json")
    assert not err, (args, rc, out, err)
    lines = [ln for ln in out.splitlines() if ln.strip()]
    assert len(lines) == 1, (args, rc, out)
    return rc, json.loads(lines[0])


def _make_env(base: Path) -> dict[str, str]:
    return dict(
        os.environ,
        QQ_HOME=str(base / "home"),
        QQ_CACHE=str(base / "cache"),
        QQ_STD=str((ROOT / "std").resolve()),
    )


def _write_pkg(pkg_dir: Path, name: str, body: str, deps_toml: str = "") -> None:
    (pkg_dir / "src").mkdir(parents=True, exist_ok=True)
    (pkg_dir / "qq.toml").write_text(f'name = "{name}"\nversion = "0.1.0"\n{deps_toml}')
    (pkg_dir / "src/lib.qq").write_text(body)


def test_zero_dep_project(qq: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="qq-pkg-verify-zero-") as td:
        base = Path(td)
        app = base / "app"
        app.mkdir()
        (app / "qq.toml").write_text('name = "app"\nversion = "0.1.0"\n')
        env = _make_env(base)

        rc, data = _run_json(qq, app, env, "pkg-verify")
        assert rc == 0 and data == {"ok": True, "n": 0}, (rc, data)

        rc_txt, out_txt, err_txt = _run(qq, app, env, "pkg-verify")
        assert rc_txt == 0 and out_txt.strip() == "ok 0" and not err_txt, (rc_txt, out_txt, err_txt)


def test_missing_lockfile_with_deps_fails_closed(qq: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="qq-pkg-verify-nolock-") as td:
        base = Path(td)
        app = base / "app"
        dep = base / "depa"
        app.mkdir()
        _write_pkg(dep, "depa", "val() uint: 1\n")
        (app / "qq.toml").write_text('name = "app"\n[deps]\ndepa = { path = "../depa" }\n')
        env = _make_env(base)

        rc, data = _run_json(qq, app, env, "pkg-verify")
        assert rc == 1 and data.get("ok") is False and data.get("err") == "missing_lock", (rc, data)

        rc_txt, out_txt, err_txt = _run(qq, app, env, "pkg-verify")
        assert rc_txt == 1 and not out_txt.strip() and "missing_lock" in err_txt, (rc_txt, out_txt, err_txt)


def test_unlocked_dep_added_to_manifest_fails_closed(qq: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="qq-pkg-verify-unlocked-") as td:
        base = Path(td)
        app = base / "app"
        depa = base / "depa"
        depb = base / "depb"
        app.mkdir()
        _write_pkg(depa, "depa", "val() uint: 1\n")
        _write_pkg(depb, "depb", "val() uint: 2\n")
        (app / "qq.toml").write_text('name = "app"\n')
        env = _make_env(base)

        rc, data = _run_json(qq, app, env, "add", "depa=path:../depa")
        assert rc == 0 and data.get("ok") is True, (rc, data)

        rc, data = _run_json(qq, app, env, "pkg-verify")
        assert rc == 0 and data == {"ok": True, "n": 1}, (rc, data)

        (app / "qq.toml").write_text(
            'name = "app"\n[deps]\ndepa = { path = "../depa" }\ndepb = { path = "../depb" }\n'
        )
        rc, data = _run_json(qq, app, env, "pkg-verify")
        assert rc == 1 and data.get("ok") is False and data.get("err") == "not_locked:depb", (rc, data)


def test_drifted_direct_and_nested_path_dep_fails_closed(qq: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="qq-pkg-verify-drift-") as td:
        base = Path(td)
        app = base / "app"
        depa = base / "depa"
        depb = base / "depb"
        app.mkdir()
        _write_pkg(depb, "depb", "val() uint: 2\n")
        _write_pkg(depa, "depa", "import depb\nval() uint: depb.val() + 1\n", '[deps]\ndepb = { path = "../depb" }\n')
        (app / "qq.toml").write_text('name = "app"\n')
        env = _make_env(base)

        rc, data = _run_json(qq, app, env, "add", "depa=path:../depa")
        assert rc == 0 and data.get("ok") is True, (rc, data)

        rc, data = _run_json(qq, app, env, "pkg-verify")
        assert rc == 0 and data == {"ok": True, "n": 2}, (rc, data)

        # Drift transitive nested path dependency.
        (depb / "src/lib.qq").write_text("val() uint: 99\n")
        rc, data = _run_json(qq, app, env, "pkg-verify")
        assert rc == 1 and data.get("ok") is False and data.get("err") == "drift:depb", (rc, data)

        # Restore depb and verify clean pass again.
        (depb / "src/lib.qq").write_text("val() uint: 2\n")
        rc, data = _run_json(qq, app, env, "pkg-verify")
        assert rc == 0 and data == {"ok": True, "n": 2}, (rc, data)

        # Drift direct path dependency.
        (depa / "src/lib.qq").write_text("import depb\nval() uint: depb.val() + 100\n")
        rc, data = _run_json(qq, app, env, "pkg-verify")
        assert rc == 1 and data.get("ok") is False and data.get("err") == "drift:depa", (rc, data)


def test_changed_source_spec_and_extra_lock_entry_and_cache_tamper(qq: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="qq-pkg-verify-spec-") as td:
        base = Path(td)
        app = base / "app"
        depa = base / "depa"
        depa_alt = base / "depa_alt"
        app.mkdir()
        _write_pkg(depa, "depa", "val() uint: 1\n")
        _write_pkg(depa_alt, "depa", "val() uint: 1\n")
        (app / "qq.toml").write_text('name = "app"\n')
        env = _make_env(base)

        rc, data = _run_json(qq, app, env, "add", "depa=path:../depa")
        assert rc == 0 and data.get("ok") is True, (rc, data)
        sha = data["pkgs"][0]["sha256"]

        # Spec changed in qq.toml to a different path even with identical contents.
        (app / "qq.toml").write_text('name = "app"\n[deps]\ndepa = { path = "../depa_alt" }\n')
        rc, data = _run_json(qq, app, env, "pkg-verify")
        assert rc == 1 and data.get("ok") is False and data.get("err") == "drift:depa", (rc, data)

        # Restore manifest, then remove dep from qq.toml so qq.lock has an extra unreferenced package.
        (app / "qq.toml").write_text('name = "app"\n')
        rc, data = _run_json(qq, app, env, "pkg-verify")
        assert rc == 1 and data.get("ok") is False and data.get("err") == "lock_extra_packages", (rc, data)

        # Restore manifest and verify cache tamper still reports structured bad array.
        (app / "qq.toml").write_text('name = "app"\n[deps]\ndepa = { path = "../depa" }\n')
        cached_lib = base / "cache" / "sha256" / sha / "src" / "lib.qq"
        cached_lib.write_text("val() uint: 777\n")
        rc, data = _run_json(qq, app, env, "pkg-verify")
        assert rc == 1 and data.get("ok") is False and data.get("n") == 1, (rc, data)
        assert isinstance(data.get("bad"), list) and len(data["bad"]) == 1, data
        assert data["bad"][0]["name"] == "depa" and "sha_mismatch" in data["bad"][0]["err"], data


def test_registry_version_drift_fails_closed(qq: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="qq-pkg-verify-reg-") as td:
        base = Path(td)
        reg = base / "reg"
        (reg / "index").mkdir(parents=True)
        _write_pkg(reg / "dist/leaf", "leaf", "val() uint: 1\n")
        (reg / "index/leaf.toml").write_text('[[version]]\nnum="0.1.0"\nsource="dir:dist/leaf"\ndeps=[]\n')
        app = base / "app"
        app.mkdir()
        (app / "qq.toml").write_text('name = "app"\n')
        env = dict(_make_env(base), QQ_REGISTRY=reg.as_uri())

        rc, data = _run_json(qq, app, env, "add", "leaf@0.1.0")
        assert rc == 0 and data.get("ok") is True, (rc, data)

        rc, data = _run_json(qq, app, env, "pkg-verify")
        assert rc == 0 and data == {"ok": True, "n": 1}, (rc, data)

        # Bump manifest version constraint while qq.lock still pins 0.1.0.
        (app / "qq.toml").write_text('name = "app"\n[deps]\nleaf = "0.2.0"\n')
        rc, data = _run_json(qq, app, env, "pkg-verify")
        assert rc == 1 and data.get("ok") is False and data.get("err") == "drift:leaf", (rc, data)


def test_missing_manifest_fails_closed(qq: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="qq-pkg-verify-nomanifest-") as td:
        base = Path(td)
        empty = base / "empty"
        empty.mkdir()
        env = _make_env(base)

        rc, data = _run_json(qq, empty, env, "pkg-verify")
        assert rc == 1 and data.get("ok") is False and data.get("err") == "no_qq_toml", (rc, data)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    qq = args.qq.resolve()
    test_zero_dep_project(qq)
    test_missing_lockfile_with_deps_fails_closed(qq)
    test_unlocked_dep_added_to_manifest_fails_closed(qq)
    test_drifted_direct_and_nested_path_dep_fails_closed(qq)
    test_changed_source_spec_and_extra_lock_entry_and_cache_tamper(qq)
    test_registry_version_drift_fails_closed(qq)
    test_missing_manifest_fails_closed(qq)
    print("PASS pkg-verify fail-closed lockfile, manifest, and path drift checks")


if __name__ == "__main__":
    main()
