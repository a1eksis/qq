#!/usr/bin/env python3
"""Compare package visibility in both compilers, including peers and lock-only snapshots."""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

from pkg_test_cases import require_cases

ROOT = Path(__file__).resolve().parents[1]


def check(qq: Path, qqc: Path, root: Path):
    config = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"),
                  QQ_CACHE_DIR=str(root / "checks"), QQ_STD=str(ROOT / "std"))
    failures = []

    def run(tool, cwd, *args):
        return subprocess.run([tool, *args], cwd=cwd, env=config, capture_output=True, text=True, timeout=30)

    def manifest(path, regular=(), dev=()):
        (path / "src").mkdir(parents=True, exist_ok=True)
        text = f'name = "{path.name}"\nversion = "1.0.0"\n'
        for section, names in (("deps", regular), ("dev-deps", dev)):
            if names:
                text += f'[{section}]\n'
                for name in names:
                    rel = Path(os.path.relpath(root / name, path)).as_posix()
                    text += f'{name} = {{ path = "{rel}" }}\n'
        (path / "qq.toml").write_text(text)

    def expect(case, path, name, value=None, *, test=False):
        # Exercise both peer lookup and explicit imports with either entry selection.
        mismatches = []
        command = "test" if test else "run"
        entries = [("src/main.qq",)] if test else [(), ("src/main.qq",)]
        body = f"main() int: {name}.value()\n"
        if test:
            condition = ">0" if value is None else f"=={value}"
            body = f'test "active package": assert({name}.value(){condition})\n'
        for prefix in ("", f"import {name}\n"):
            (path / "src/main.qq").write_text(prefix + body)
            for tool in (qq, qqc):
                for files in entries:
                    if test and value is not None:
                        result = run(tool, path, command, "--json", "-t", "interp", *files)
                        require_cases(result, files, "active package")
                        continue
                    p = run(tool, path, command, "-t", "interp", *files)
                    output = p.stdout + p.stderr
                    if value is None:
                        ok = p.returncode == 1 and "E108" in output and name in output
                    else:
                        ok = p.returncode == value
                    if not ok:
                        mode = "import" if prefix else "peer"
                        entry = "file" if files else "default"
                        mismatches.append(f"{tool.name}/{mode}/{entry}={p.returncode}")
        if mismatches:
            failures.append(f"{case} {name} expected {value or 'E108'} | " + ", ".join(mismatches))

    plain, ws = root / "plain", root / "workspace"
    app, other = ws / "app", ws / "other"
    fixture, helper = root / "fixture", root / "helper"
    manifest(helper)
    manifest(fixture, regular=["helper"])
    (fixture / "src/lib.qq").write_text("import helper\nvalue() int: helper.value()\n")
    leaf = helper / "src/lib.qq"
    leaf.write_text("value() int: 7\n")
    manifest(plain, dev=["fixture"])
    manifest(app)
    manifest(other, dev=["fixture"])
    (ws / "qq.toml").write_text('[workspace]\nmembers = ["app", "other"]\n')
    for project in (plain, ws):
        p = run(qq, project, "sync", "--json")
        assert p.returncode == 0 and json.loads(p.stdout)["n"] == 2, p
    leaf.write_text("value() int: 9\n")

    for name in ("fixture", "helper"):
        expect("own dev", plain, name)
        expect("own test", plain, name, 9, test=True)
        expect("sibling dev", app, name)
        expect("sibling test", app, name, test=True)
    expect("member test", other, "fixture", 9, test=True)
    local = app / "src/fixture.qq"
    local.write_text("value() int: 11\n")
    expect("local fallback", app, "fixture", 11)
    local.unlink()

    # An active route wins even if a sibling or a dev edge reaches the same pin.
    manifest(other, regular=["fixture"])
    expect("sibling regular", app, "helper")
    manifest(app, regular=["fixture"], dev=["fixture", "helper"])
    expect("shared root", app, "fixture", 9)
    expect("shared child", app, "helper", 9)

    manifest(other)
    manifest(app, regular=["fixture"], dev=["helper"])
    expect("regular parent of dev-only name", app, "helper", 9)

    # An incomplete sibling edit cannot affect an active route. Classifying
    # a lock-only snapshot still requires every sibling declaration.
    for delimiter in ("", '"' * 3, "'" * 3):
        prefix = f"description={delimiter}\n[workspace]\n{delimiter}\n" if delimiter else ""
        (other / "qq.toml").write_text(prefix + 'name="other"\n[deps]\nworkspace="1.0.0"\nfixture = "\n')
        expect("active child during a sibling edit", app, "helper", 9)
    manifest(app, dev=["fixture"])
    local.write_text("value() int: 11\n")
    expect("local shadows an inactive dev pin during a sibling edit", app, "fixture", 11)
    local.unlink()
    expect("own test during a sibling edit", app, "fixture", 9, test=True)
    manifest(app)
    (app / "src/main.qq").write_text("import helper\nmain() int: helper.value()\n")
    for tool in qq, qqc:
        p = run(tool, app, "run", "-t", "interp")
        assert p.returncode == 1 and p.stderr, p
    assert run(qq, ws, "sync", "--locked").returncode == 1

    # The workspace root determines membership, so its metadata is mandatory.
    manifest(other)
    manifest(app, regular=["fixture"])
    root_doc = ws / "qq.toml"
    clean = root_doc.read_text()
    root_doc.write_text(clean + "[deps]\ntypo = 123\n")
    for tool in qq, qqc:
        p = run(tool, app, "run", "-t", "interp")
        assert p.returncode == 1 and "bad_workspace_manifest" in p.stderr, p
    root_doc.write_text(clean)

    outer = root / "overlap"
    normal, nested = outer / "normal", outer / "nested"
    inner = nested / "inner"
    for project in normal, nested, inner:
        manifest(project, dev=["fixture"] if project == nested else ())
        (project / "src/main.qq").write_text('main() int: 0\ntest "member": assert(true)\n')
    with (nested / "qq.toml").open("a") as file:
        file.write('[workspace]\nmembers = ["inner"]\n')
    outer_doc = outer / "qq.toml"
    outer_doc.write_text('[workspace]\nmembers = ["normal"]\n')
    for project in outer, nested:
        p = run(qq, project, "sync", "--json")
        assert p.returncode == 0 and json.loads(p.stdout)["ok"], p
    p = run(qq, nested, "why", "fixture", "--json")
    assert p.returncode == 0 and json.loads(p.stdout)["path"] == ["fixture"], p
    outer_lock = (outer / "qq.lock").read_bytes()
    for member in "nested", "nested/inner":
        outer_doc.write_text(f'[workspace]\nmembers = ["normal", "{member}"]\n')
        reason = f"workspace_nested_member:{member}"
        for args in (("sync",), ("why", "fixture")):
            p = run(qq, outer, *args, "--json")
            assert p.returncode == 1 and json.loads(p.stdout) == {"ok": False, "err": reason}, p
        p = run(qq, outer, "test", "--workspace", "-t", "interp", "--json")
        assert p.returncode == 2 and reason in p.stderr, p
        for tool in qq, qqc:
            p = run(tool, normal, "run", "-t", "interp")
            assert p.returncode == 1 and reason in p.stderr, p
        assert (outer / "qq.lock").read_bytes() == outer_lock

    deep_root = root / "deep"
    relative = "/".join(["d"] * 64)
    deep = deep_root / relative
    deep_fixture = deep.with_name("fixture")
    manifest(deep_fixture)
    manifest(deep)
    (deep / "qq.toml").write_text('[deps]\nfixture = { path = "../fixture" }\n')
    (deep / "src/main.qq").write_text(
        'import fixture\nmain() int: fixture.value()\ntest "deep member": assert(fixture.value() == 7)\n'
    )
    (deep_fixture / "src/lib.qq").write_text("value() int: 7\n")
    (deep_root / "qq.toml").write_text(f'[workspace]\nmembers = ["{relative}"]\n')
    p = run(qq, deep_root, "sync", "--json")
    assert p.returncode == 0 and json.loads(p.stdout)["n"] == 1, p
    p = run(qq, deep / "src", "why", "fixture", "--json")
    assert p.returncode == 0 and json.loads(p.stdout)["path"] == ["fixture"], p
    for tool in qq, qqc:
        p = run(tool, deep, "run", "-t", "interp")
        assert p.returncode == 7 and not p.stderr, p
    p = run(qq, deep / "src", "test", "--workspace", "-t", "interp", "--json")
    require_cases(p, [deep / "src/main.qq"], "deep member")
    assert not (deep / "qq.lock").exists()

    # Removing the final declaration leaves the verified snapshot available offline.
    for path in (plain, app, other):
        manifest(path)
    for path in (fixture, helper):
        path.rename(root / f"{path.name}-offline")
    for path in (plain, app):
        expect("orphan", path, "fixture", 7)
    assert not failures, "\n" + "\n".join(failures)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-scope-") as tmp:
        check(args.qq.resolve(), args.qqc.resolve(), Path(tmp).resolve())
    print("PASS production and test dependency scope on both compilers")
