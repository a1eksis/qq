#!/usr/bin/env python3
"""Check cross-target builds keep live workspace dependencies and one stable lock."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

from direct_host import direct_runner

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
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-workspace-targets-") as tmp:
        ran = check(args.qq.resolve(), Path(tmp))
    if ran:
        print("PASS workspace target builds resolve live sources with one stable lock")


if __name__ == "__main__":
    main()
