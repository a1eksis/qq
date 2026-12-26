#!/usr/bin/env python3
"""Check cross-target builds keep live workspace dependencies and one stable lock."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

from direct_host import direct_runner
from test_pkg_mvs import Project, V
from test_pkg_vendor import command, workspace

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ("x86_64-linux", "aarch64-linux", "riscv64-linux")


def run(compiler: Path, args: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(compiler), *args], cwd=cwd, env=env, text=True,
                          capture_output=True, timeout=60)


def check(compiler: Path, root: Path) -> bool:
    app = root / "apps" / "app"
    bridge = root / "libs" / "bridge"
    units = root / "libs" / "units"
    for package in (app, bridge, units):
        (package / "src").mkdir(parents=True)

    (root / "qq.toml").write_text(
        '[workspace]\nmembers = ["apps/app", "libs/bridge", "libs/units"]\n'
    )
    (app / "qq.toml").write_text(
        'name = "app"\nversion = "0.1.0"\nentry = "src/main.qq"\n'
        '[deps]\nbridge = { path = "../../libs/bridge" }\n'
    )
    (bridge / "qq.toml").write_text(
        'name = "bridge"\nversion = "1.0.0"\n'
        '[deps]\nunits = { path = "../units" }\n'
    )
    (units / "qq.toml").write_text('name = "units"\nversion = "1.0.0"\n')
    (app / "src" / "main.qq").write_text("import bridge\nmain() int: bridge.value()\n")
    (bridge / "src" / "lib.qq").write_text("import units\nvalue() int: units.value()\n")
    leaf_source = units / "src" / "lib.qq"
    leaf_source.write_text("value() int: 17\n")

    env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"),
               QQ_CACHE_DIR=str(root / "checks"), QQ_STD=str(ROOT / "std"))
    workspace_lock = root / "qq.lock"

    def checked(compiler: Path, args: list[str], cwd: Path = app, code: int = 0):
        result = run(compiler, args, cwd, env)
        assert result.returncode == code and not result.stderr, (
            compiler.name, args, result.returncode, result.stdout, result.stderr
        )
        return result

    checked(compiler, ["sync", "--json"])
    lock = workspace_lock.read_bytes()
    assert b'name = "bridge"' in lock and b'name = "units"' in lock, lock
    assert not (app / "qq.lock").exists() and not (bridge / "qq.lock").exists()

    targets = [(target, direct_runner(target, root)) for target in TARGETS]
    targets = [(target, runner) for target, runner in targets if runner is not None]
    if not targets:
        print("SKIP workspace target test requires an executable Linux target runner")
        return False

    def build_targets(value: int, lock: bytes, phase: str, locked: bool = True) -> None:
        if locked:
            checked(compiler, ["sync", "--locked", "--json"])
        for target, runner in targets:
            output = root / f"{phase}-{compiler.name}-{target}-{value}"
            checked(compiler, ["build", "-t", target, "--release", "--verify-output",
                               "src/main.qq", "-o", str(output)])
            result = subprocess.run([*runner, str(output)], cwd=app, env=env,
                                    capture_output=True, text=True, timeout=30)
            assert (result.returncode, result.stdout, result.stderr) == (value, "", ""), (
                target, value, result.returncode, result.stdout, result.stderr
            )
            assert workspace_lock.read_bytes() == lock, (target, "lock changed")
            assert not (app / "qq.lock").exists() and not (bridge / "qq.lock").exists()

    build_targets(17, lock, "initial")
    leaf_source.write_text("value() int: 23\n")
    build_targets(23, lock, "live", locked=False)
    rejected = run(compiler, ["sync", "--locked", "--json"], app, env)
    assert rejected.returncode == 1 and not rejected.stderr, rejected
    assert rejected.stdout.strip() == '{"ok":false,"err":"drift:units"}', rejected.stdout
    assert workspace_lock.read_bytes() == lock, "locked failure modified the shared lock"
    checked(compiler, ["sync", "--json"])
    refreshed_lock = workspace_lock.read_bytes()
    assert refreshed_lock != lock, "local path source edit did not refresh its lock hash"
    build_targets(23, refreshed_lock, "refreshed")
    check_registry_vendor(compiler, root / "registry-replay", *targets[0])
    return True



def check_registry_vendor(compiler: Path, root: Path, target: str, runner: tuple[str, ...]) -> None:
    project = Project(root, compiler, None)
    ws = workspace(project)
    project.sync(mid=V, common=V, sibling=V)
    before = project.snapshot()
    relocated = root / "relocated-cache"
    project.cache.rename(relocated)
    project.registry.rename(root / "offline-registry")
    project.config["QQ_CACHE"] = str(relocated)
    empty = root / "empty-cache"
    cold = dict(project.config, QQ_CACHE=str(empty), QQ_CACHE_DIR=str(root / "cold-checks"))
    entry = project.app / "src/main.qq"

    def build(phase, cwd, env):
        out = root / phase
        result = run(compiler, ["build", "-t", target, "--release", "--verify-output",
                               str(entry.relative_to(cwd)), "-o", str(out)], cwd, env)
        assert before == project.snapshot(), (phase, "workspace manifest or lock changed")
        return result, out

    def execute(phase, cwd, env):
        result, out = build(phase, cwd, env)
        assert result.returncode == 0 and not result.stderr, (phase, result)
        executed = subprocess.run([*runner, str(out)], cwd=cwd, env=env, capture_output=True,
                                  text=True, timeout=30)
        assert (executed.returncode, executed.stdout, executed.stderr) == (7, "", ""), executed

    execute("warm", project.app, project.config)
    missing, out = build("missing", ws, cold)
    assert missing.returncode == 1 and "cache_missing" in missing.stderr, missing
    assert not out.exists() and not empty.exists()
    assert command(project, "vendor")["n"] == 3
    execute("vendored", ws, cold)
    assert not empty.exists() and not (project.app / "qq.lock").exists()
    print(f"PASS {target} workspace registry pins build from relocated cache and offline vendor")


def check_bundle_lock(compiler: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="qq-workspace-bundle-lock-") as tmp:
        root = Path(tmp)
        app, units = root / "apps/app", root / "libs/units"
        (app / "src").mkdir(parents=True)
        (units / "src").mkdir(parents=True)
        (root / "qq.toml").write_text('[workspace]\nmembers = ["apps/app", "libs/units"]\n')
        (app / "qq.toml").write_text(
            'name = "app"\nversion = "0.1.0"\nentry = "src/main.qq"\n'
            '[deps]\nunits = { path = "../../libs/units" }\n'
            '[allow-unsafe]\nunits = ["mem", "extern"]\n'
        )
        (units / "qq.toml").write_text(
            'name = "units"\nversion = "1.0.0"\n[link]\nc_sources = ["units.c"]\n'
        )
        source = units / "units.c"
        source.write_text("int units_value(void) { return 17; }\n")
        (units / "src/lib.qq").write_text(
            'extern "units_value" units_value() i32 uses io\n'
            "value() int uses io mem: units_value()\n"
        )
        (app / "src/main.qq").write_text(
            "import units\nmain() int uses io mem: units.value()\n"
        )
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"),
                   QQ_STD=str(ROOT / "std"))
        lock_path = root / "qq.lock"

        def checked(args: list[str], cwd: Path = app, code: int = 0):
            result = run(compiler, args, cwd, env)
            assert result.returncode == code and not result.stderr, (
                args, result.returncode, result.stdout, result.stderr
            )
            return result

        checked(["sync", "--json"])
        lock = lock_path.read_bytes()
        assert not (app / "qq.lock").exists() and lock_path.is_file()

        def built(value: int, phase: str) -> None:
            output = root / phase
            checked(["build", "-t", "native", "--release", "src/main.qq", "-o", str(output)])
            result = subprocess.run([str(output)], cwd=app, env=env, text=True,
                                    capture_output=True, timeout=30)
            assert (result.returncode, result.stdout, result.stderr) == (value, "", ""), result

        built(17, "initial")
        source.write_text("int units_value(void) { return 23; }\n")
        rejected = checked(["sync", "--locked", "--json"], code=1)
        assert rejected.stdout.strip() == '{"ok":false,"err":"drift:units"}', rejected.stdout
        assert lock_path.read_bytes() == lock, "locked bundle drift changed the shared lock"
        built(23, "live")
        assert lock_path.read_bytes() == lock, "build changed the shared lock"
        checked(["sync", "--json"])
        refreshed = lock_path.read_bytes()
        assert refreshed != lock, "bundled C source edit did not refresh its package hash"
        built(23, "refreshed")


def check_path_identity(compiler: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="qq-workspace-path-identity-") as tmp:
        root = Path(tmp)
        app, bridge, units = root / "apps/app", root / "libs/bridge", root / "libs/units"
        alt = root / "alt/units"
        for package in (app, bridge, units, alt):
            (package / "src").mkdir(parents=True)
        (root / "qq.toml").write_text(
            '[workspace]\nmembers = ["apps/app", "libs/bridge", "libs/units"]\n'
        )
        (app / "qq.toml").write_text(
            'name = "app"\nversion = "0.1.0"\n[deps]\nbridge = { path = "../../libs/bridge" }\n'
        )
        (bridge / "qq.toml").write_text(
            'name = "bridge"\nversion = "1.0.0"\n[deps]\nunits = { path = "../units" }\n'
        )
        units_manifest = 'name = "units"\nversion = "1.0.0"\n'
        units_source = "value() int: 7\n"
        for package in (units, alt):
            (package / "qq.toml").write_text(units_manifest)
            (package / "src/lib.qq").write_text(units_source)
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"),
                   QQ_STD=str(ROOT / "std"))
        result = run(compiler, ["sync", "--json"], app, env)
        assert result.returncode == 0 and not result.stderr, result
        lock_path = root / "qq.lock"
        lock_text = lock_path.read_text()
        start = lock_text.index('name = "units"')
        source_start = lock_text.index('source = "path:', start)
        source_end = lock_text.index('"', source_start + len('source = "'))
        locked_source = lock_text[source_start + len('source = "'):source_end]
        locked_path = locked_source.removeprefix("path:")
        base = next((candidate for candidate in (root, app, bridge)
                     if (candidate / locked_path).resolve() == units.resolve()), None)
        assert base is not None, (locked_source, units)
        alt_path = os.path.relpath(alt, base).replace(os.sep, "/")
        tampered = lock_text[:source_start] + f'source = "path:{alt_path}"' + lock_text[source_end + 1:]
        assert tampered != lock_text
        lock_path.write_text(tampered)
        rejected = run(compiler, ["sync", "--locked", "--json"], app, env)
        assert rejected.returncode == 1 and not rejected.stderr, rejected
        assert rejected.stdout.strip() == '{"ok":false,"err":"drift:units"}', rejected.stdout
        assert lock_path.read_text() == tampered, "locked path retarget changed the lock"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-workspace-targets-") as tmp:
        ran = check(args.qq.resolve(), Path(tmp))
    check_bundle_lock(args.qq.resolve())
    check_path_identity(args.qq.resolve())
    if ran:
        print("PASS workspace target builds resolve live sources with one stable lock")
    print("PASS workspace lock tracks live bundled C sources")
    print("PASS workspace lock rejects retargeted identical local packages")


if __name__ == "__main__":
    main()
