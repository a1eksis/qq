#!/usr/bin/env python3
"""Check workspace imports before and after a shared registry lock refresh."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from pkg_test_cases import require_cases
from test_pkg_mvs import package


ROOT = Path(__file__).resolve().parents[1]
INITIAL = "^1.0.0"
TIGHTER = ">=1.1.0 <2.0.0"


def check(qq, qqc, root):
    workspace = root / "workspace"
    app = workspace / "app"
    suite = workspace / "suite"
    for project in app, suite:
        (project / "src").mkdir(parents=True)
    (workspace / "qq.toml").write_text('[workspace]\nmembers=["app","suite"]\n')
    manifest = app / "qq.toml"
    lock = workspace / "qq.lock"
    (suite / "qq.toml").write_text(f'name="suite"\n[dev-deps]\nbridge="{INITIAL}"\n')

    registry = root / "registry"
    (registry / "index").mkdir(parents=True)
    for name, version, value, deps in (
        ("anchor", "1.0.0", 4, ["leaf@1.0.0"]),
        ("bridge", "1.0.0", 10, ["leaf@1.0.0"]),
        ("bridge", "1.1.0", 11, []),
        ("leaf", "1.0.0", 12, []),
        ("spare", "1.0.0", 13, []),
    ):
        package(registry, name, version, deps)
        (registry / "pkgs" / f"{name}-{version}" / "lib.qq").write_text(f"value() int: {value}\n")
    config = dict(HOME=str(root), TMPDIR=str(root), QQ_HOME=str(root / "home"),
                  QQ_CACHE=str(root / "cache"), QQ_CACHE_DIR=str(root / "checks"),
                  QQ_STD=str(ROOT / "std"), QQ_REGISTRY=registry.as_uri())

    def run(tool, cwd, *args):
        return subprocess.run([tool, *args], cwd=cwd, env=config, capture_output=True,
                              text=True, timeout=30)

    def app_deps(*, bridge=INITIAL, anchor=False, spare=False, dev=None):
        text = f'name="app"\n[deps]\nbridge="{bridge}"\n'
        if anchor:
            text += f'anchor="{INITIAL}"\n'
        if spare:
            text += f'spare="{INITIAL}"\n'
        if dev:
            text += f'[dev-deps]\nbridge="{dev}"\n'
        manifest.write_text(text)

    def sync(*args, failure=None):
        result = run(qq, app, "sync", "--json", *args)
        report = json.loads(result.stdout)
        assert result.returncode == int(failure is not None) and not result.stderr, result
        assert report["ok"] == (failure is None), report
        if failure:
            assert report["err"] == failure, report
        return report

    def load(project, name, value=0, *, test=False, failure=None, explicit=True):
        source = "src/main.qq"
        prefix = f"import {name}\n" if explicit else ""
        body = f'test "package route": assert({name}.value()=={value})\n' if test else (
            f"main() int: {name}.value()\n")
        (project / source).write_text(prefix + body)
        args = ("test", "--json", "-t", "interp", source) if test else ("run", "-t", "interp")
        for tool in qq, qqc:
            result = run(tool, project, *args)
            if failure:
                assert result.returncode == 1 and failure in result.stderr + result.stdout, result
            elif test:
                require_cases(result, [source], "package route")
            else:
                assert result.returncode == value and not result.stdout and not result.stderr, result

    app_deps(anchor=True, spare=True)
    assert sync()["n"] == 4
    old_lock = lock.read_bytes()
    app_deps(bridge=TIGHTER)
    sync("--locked", failure="lock_mvs_conflict:bridge")
    load(app, "bridge", failure="drift:bridge")
    for explicit in True, False:
        load(app, "leaf", failure="E108", explicit=explicit)
    load(app, "spare", 13)
    load(suite, "leaf", failure="E108")
    load(suite, "leaf", 12, test=True)

    # A current route continues to supply a pin also reached by a stale root.
    app_deps(bridge=TIGHTER, anchor=True)
    load(app, "leaf", 12)
    app_deps(dev=TIGHTER)
    load(app, "leaf", 12)
    load(app, "leaf", test=True, failure="E108")
    assert lock.read_bytes() == old_lock and not (app / "qq.lock").exists()

    app_deps(bridge=TIGHTER)
    assert sync()["n"] == 1 and sync("--locked")["fetched"] == 0
    load(app, "bridge", 11)
    load(app, "leaf", failure="E108")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-workspace-pin-") as tmp:
        check(args.qq.resolve(), args.qqc.resolve(), Path(tmp).resolve())
    print("PASS workspace registry pin refresh and transitive import scope")


if __name__ == "__main__":
    main()
