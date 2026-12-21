#!/usr/bin/env python3
"""Exercise the POSIX installer, the installed compiler and checked release updates offline."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INSTALL_SH = ROOT / "scripts" / "install.sh"

SANDBOX = tempfile.TemporaryDirectory(prefix="qq_install_")
PREFIX = Path(SANDBOX.name) / "install directory"
WORK = Path(SANDBOX.name) / "work"
FAKE_HOME = Path(SANDBOX.name) / "home"
NON_QQ_DIR = Path(SANDBOX.name) / "unrelated"


def run(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    expect_rc: int = 0,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if p.returncode != expect_rc:
        raise AssertionError(
            f"command {cmd!r} in {cwd} exited with rc={p.returncode} (expected {expect_rc})\n"
            f"stdout:\n{p.stdout}\nstderr:\n{p.stderr}"
        )
    return p


def base_env(*, with_path_prefix: bool = False) -> dict[str, str]:
    env = dict(os.environ)
    env.pop("QQ_STD", None)
    env["HOME"] = str(FAKE_HOME)
    env["SHELL"] = "/bin/zsh"
    env.pop("ZDOTDIR", None)
    if with_path_prefix:
        env["PATH"] = f"{PREFIX / 'bin'}:{env.get('PATH', '/usr/bin:/bin')}"
    return env


def check_source_build() -> None:
    src = WORK / "source checkout"
    for d in ("scripts", "selfhost", "target/release", "bin"):
        (src / d).mkdir(parents=True)
    installer = src / "scripts/install.sh"
    shutil.copy2(INSTALL_SH, installer)
    cargo = src / "scripts/cargo"
    cargo.write_text("""#!/bin/sh
set -e
test "$*" = "build --release --bin qqc --target-dir target"
echo fresh > target/release/qqc
""")
    cargo.chmod(0o755)
    # Stop at bootstrap so the fixture never builds or installs a compiler.
    (src / "selfhost/bootstrap.sh").write_text("""set -e
test "$1" = --install
cat "${QQC0:-$SRC/target/release/qqc}"
exit 37
""")
    env = dict(base_env(), SRC=str(src), CARGO_TARGET_DIR=str(WORK / "elsewhere"))
    env.pop("QQC0", None)
    env["PATH"] = f"{cargo.parent}:{env['PATH']}"
    cmd = ["sh", str(installer), "--quiet", "--prefix", str(WORK / "prefix")]
    assert run(cmd, cwd=WORK, env=env, expect_rc=37).stdout == "fresh\n"
    (src / "bin/qq").touch(mode=0o755)
    seed = src / "target/release/qqc"
    seed.write_text("stale")
    seed.chmod(0o755)
    cmd.append("--from-source")
    assert run(cmd, cwd=WORK, env=env, expect_rc=37).stdout == "fresh\n"
    cargo.write_text("#!/bin/sh\nexit 1\n")
    run(cmd, cwd=WORK, env=env, expect_rc=1)
    (WORK / "custom seed").write_text("custom")
    env["QQC0"] = "./custom seed"
    assert run(cmd, cwd=WORK, env=env, expect_rc=37).stdout == "custom"


def check_update(version: str, env: dict[str, str]) -> None:
    target = {("Darwin", "arm64"): "aarch64-macos", ("Linux", "x86_64"): "x86_64-linux",
              ("Linux", "aarch64"): "aarch64-linux"}[(platform.system(), platform.machine())]
    tag = "v" + version
    run([sys.executable, str(ROOT / "scripts/package.py"), tag, target, str(ROOT / "bin/qq")],
        cwd=WORK, env=env)
    archive = WORK / f"dist/qq-{tag}-{target}.tar.gz"
    sums = archive.parent / "SHA256SUMS.txt"
    # Use the actual release archive and installed dispatcher. Only the transport is local.
    stub = WORK / "curl"
    stub.write_text("""#!/bin/sh
set -eu
while [ "$1" != -o ]; do shift; done
case "$3" in
  https://github.com/qq-core/qq/releases/latest/download/SHA256SUMS.txt|\
  https://github.com/qq-core/qq/releases/download/"$TAG"/*) cp "$DIST/${3##*/}" "$2" ;;
  *) exit 1 ;;
esac
""")
    stub.chmod(0o755)
    offline = dict(env, DIST=str(archive.parent), TAG=tag, PATH=f"{WORK}:{env['PATH']}")

    def update(*args, rc=0):
        return json.loads(run(["qq", "update", *args, "--json"], cwd=WORK, env=offline, expect_rc=rc).stdout)

    old = (PREFIX / "current").resolve(strict=True)
    sums.write_text(f"{'0' * 64}  {archive.name}\n")
    assert update(rc=1)["ok"] is False
    assert (PREFIX / "current").resolve(strict=True) == old
    sums.write_text(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
    assert update("--check") == dict(ok=True, version=version, available=version, changed=False)
    assert (PREFIX / "current").resolve(strict=True) == old
    assert update("--version", version) == dict(ok=True, version=version, changed=True)
    assert not old.exists() and not (PREFIX / "bin/qq-a64").exists()
    archive.unlink()
    assert update() == dict(ok=True, version=version, changed=False)


def check_project(env: dict[str, str]) -> None:
    run(["qq", "init", "app"], cwd=WORK, env=env)
    app = WORK / "app"
    out = app / "app_rel"

    def qq(*args):
        return run(["qq", *args], cwd=app, env=env).stdout.strip()

    qq("check")
    qq("build", "--release", "-o", str(out))
    assert run([str(out)], cwd=app, env=env).stdout.strip() == "hi"
    assert run([str(out), "qq"], cwd=app, env=env).stdout.strip() == "qq"
    assert qq("d", "--affected", "message") == "ok 1"

    (app / "src/main.qq").write_text(
        "import std/math\n\n"
        "main() uses io:\n"
        " v = math.sqrt(math.f64_from_bits(0x3ff0_0000_0000_0003))\n"
        " print_u(math.f64_bits(v))\n\n"
        'test "installed std math sqrt":\n'
        " assert(math.f64_bits(math.sqrt(math.f64_from_bits(0x3ff0_0000_0000_0003))) == 0x3ff0_0000_0000_0001)\n"
        " assert(math.sqrt_f32(4.0) == 2.0)\n"
    )
    qq("build", "--release", "-o", str(out))
    assert run([str(out)], cwd=app, env=env).stdout.strip() == str(0x3FF0_0000_0000_0001)
    report = qq("test")
    assert "1 passed" in report or "ok 1" in report, report
    safety = json.loads(qq("safety", "--json"))
    assert safety["ok"] and not safety.get("root_unsafe_blocks") and not safety.get("possible_leaks"), safety


def main() -> None:
    FAKE_HOME.mkdir()
    WORK.mkdir()
    rc = FAKE_HOME / ".zshrc"
    rc.write_text("export FOO=bar\n")
    env = base_env(with_path_prefix=True)

    def install(*options, dest=PREFIX, rc=0):
        return run(["sh", str(INSTALL_SH), "--prefix", str(dest), *options],
                   cwd=WORK, env=base_env(), expect_rc=rc).stdout

    install("--uninstall", dest="/", rc=1)
    NON_QQ_DIR.mkdir()
    license_file = NON_QQ_DIR / "LICENSE"
    shutil.copyfile(ROOT / "LICENSE", license_file)
    install(dest=NON_QQ_DIR, rc=1)
    install("--uninstall", dest=NON_QQ_DIR, rc=1)
    assert list(NON_QQ_DIR.iterdir()) == [license_file] and license_file.read_bytes() == (ROOT / "LICENSE").read_bytes()
    check_source_build()

    # Interrupt activation. The retry below must work in the same prefix.
    fail = WORK / "mv"
    fail.write_text("#!/bin/sh\nexit 73\n")
    fail.chmod(0o755)
    run(["sh", str(INSTALL_SH), "--prefix", str(PREFIX)], cwd=WORK,
        env=dict(env, PATH=f"{WORK}:{env['PATH']}"), expect_rc=73)
    fail.unlink()
    assert f'export PATH="{PREFIX}/bin:$PATH"' in install()
    assert list(FAKE_HOME.iterdir()) == [rc] and rc.read_text() == "export FOO=bar\n"
    assert (PREFIX / "LICENSE").read_bytes() == (ROOT / "LICENSE").read_bytes()
    assert not list((PREFIX / "std").rglob(".DS_Store"))
    assert "OK:" in install("--check")
    link = WORK / "qq_symlink"
    link.symlink_to(PREFIX / "bin/qq")
    binaries = [str(link), "qq"]
    if (ROOT / "bin/qq-a64").exists():
        binaries.append("qq-a64")
    for binary in binaries:
        result = run([binary, "find", "parse decimal", "--json"], cwd=WORK, env=env)
        assert any(row.get("name") == "Parser.parse_f64" for row in json.loads(result.stdout))
    version = run(["qq", "--version"], cwd=WORK, env=env).stdout.strip().removeprefix("qq ")
    check_project(env)

    install("--modify-path")
    changed = rc.read_text()
    assert f'export PATH="{PREFIX}/bin:$PATH"' in changed
    install("--modify-path")
    assert rc.read_text() == changed
    cache = PREFIX / "pkg"
    cache.mkdir()
    (cache / "keep").write_text("cached")
    check_update(version, env)
    install("--uninstall", "--modify-path")
    install("--uninstall")
    assert rc.read_text() == "export FOO=bar\n"
    assert list(PREFIX.iterdir()) == [cache] and (cache / "keep").read_text() == "cached"
    shutil.rmtree(cache)
    install()
    install("--uninstall")
    install("--uninstall")
    assert not PREFIX.exists()
    print("PASS: installed SDK, PATH, source builds, package updates, integrity failure and uninstall")


if __name__ == "__main__":
    with SANDBOX:
        main()
