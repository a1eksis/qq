#!/usr/bin/env python3
"""End-to-end verification suite for `scripts/install.sh`.

Installs `qq` into a temporary prefix, exercises the installed
toolchain from an unrelated working directory with `QQ_STD`
explicitly UNSET (both via direct path, via PATH lookup, and via symlink), verifies
zero dotfile modifications by default, tests opt-in `--modify-path` against an
isolated fake HOME, verifies `--check` and clean `--uninstall` (plus safety guards),
and checks source builds with missing, stale, and explicit seed compilers.

Usage:
  python3 bench/test_install.py
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INSTALL_SH = ROOT / "scripts" / "install.sh"

SANDBOX = tempfile.TemporaryDirectory(prefix="qq_install_")
PREFIX = Path(SANDBOX.name) / "prefix"
WORK = Path(SANDBOX.name) / "work"
FAKE_HOME = Path(SANDBOX.name) / "home"
NON_QQ_DIR = Path(SANDBOX.name) / "unrelated"


def run(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    expect_rc: int | None = 0,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if expect_rc is not None and p.returncode != expect_rc:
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


def main() -> int:
    t0 = time.perf_counter()
    checks_passed = 0

    try:
        # 1) POSIX sh syntax check
        run(["sh", "-n", str(INSTALL_SH)], cwd=ROOT, env=base_env())
        checks_passed += 1

        # Prepare isolated fake HOME with sentinel dotfiles and unrelated workdir
        FAKE_HOME.mkdir(parents=True, exist_ok=True)
        WORK.mkdir(parents=True, exist_ok=True)
        sentinels = {
            FAKE_HOME / ".zshrc": "# sentinel zshrc\nexport FOO=bar\n",
            FAKE_HOME / ".bashrc": "# sentinel bashrc\n",
            FAKE_HOME / ".profile": "# sentinel profile\n",
        }
        for path, content in sentinels.items():
            path.write_text(content, encoding="utf-8")

        # 2) Install into the isolated prefix (without --modify-path)
        ins = run(
            ["sh", str(INSTALL_SH), "--prefix", str(PREFIX)],
            cwd=ROOT,
            env=base_env(),
        )
        assert f'export PATH="{PREFIX}/bin:$PATH"' in ins.stdout, (
            f"missing PATH instructions in install output:\n{ins.stdout}"
        )
        checks_passed += 1

        # 3) Verify ZERO dotfiles were modified when --modify-path was omitted
        for path, content in sentinels.items():
            assert path.read_text(encoding="utf-8") == content, f"dotfile modified unexpectedly: {path}"
        checks_passed += 1

        # 4) Verify self-contained installed layout
        required_files = [
            PREFIX / "bin" / "qq",
            PREFIX / "libexec" / "qq",
            PREFIX / "std" / "math.qq",
            PREFIX / "ai.txt",
            PREFIX / "llms.txt",
            PREFIX / "STABILITY.md",
            PREFIX / "SPEC.md",
            PREFIX / "skills" / "qq" / "SKILL.md",
        ]
        if (ROOT / "bin" / "qq-a64").exists():
            required_files.extend([PREFIX / "bin" / "qq-a64", PREFIX / "libexec" / "qq-a64"])
        for rf in required_files:
            assert rf.exists(), f"missing installed file: {rf}"
        assert (PREFIX / "LICENSE").read_bytes() == (ROOT / "LICENSE").read_bytes()
        assert os.access(PREFIX / "bin" / "qq", os.X_OK), "bin/qq not executable"
        assert os.access(PREFIX / "libexec" / "qq", os.X_OK), "libexec/qq not executable"
        # Ensure no .DS_Store leaked into installed std/
        assert not list((PREFIX / "std").rglob(".DS_Store")), "stray .DS_Store copied into prefix/std"
        checks_passed += 1

        # 5) Verify `scripts/install.sh --check`
        chk = run(
            ["sh", str(INSTALL_SH), "--prefix", str(PREFIX), "--check"],
            cwd=WORK,
            env=base_env(),
        )
        assert "OK:" in chk.stdout, f"unexpected --check output: {chk.stdout}"
        checks_passed += 1

        # 6) Verify `<prefix>/bin/qq --version` from unrelated workdir with QQ_STD UNSET
        env_no_std = base_env(with_path_prefix=False)
        env_path = base_env(with_path_prefix=True)
        ver_direct = run([str(PREFIX / "bin" / "qq"), "--version"], cwd=WORK, env=env_no_std)
        assert ver_direct.stdout.strip().startswith("qq "), f"bad --version: {ver_direct.stdout!r}"
        ver_path = run(["qq", "--version"], cwd=WORK, env=env_path)
        assert ver_path.stdout == ver_direct.stdout, "PATH qq --version mismatch"
        # Also verify zero-arg invocation doesn't fail on POSIX sh `set -u` / `"$@"`
        zero_arg = run([str(PREFIX / "bin" / "qq")], cwd=WORK, env=env_no_std, expect_rc=None)
        assert "unbound variable" not in zero_arg.stderr.lower(), f"wrapper failed on zero args: {zero_arg.stderr}"
        checks_passed += 1

        # 7) Verify `qq find "parse decimal" --json` via direct path, PATH, and symlink (QQ_STD unset!)
        for label, cmd, env_use in [
            ("direct", [str(PREFIX / "bin" / "qq"), "find", "parse decimal", "--json"], env_no_std),
            ("PATH", ["qq", "find", "parse decimal", "--json"], env_path),
        ]:
            fres = run(cmd, cwd=WORK, env=env_use)
            fdata = json.loads(fres.stdout)
            assert isinstance(fdata, list) and any(
                isinstance(x, dict) and x.get("name") == "Parser.parse_f64" for x in fdata
            ), f"{label} qq find returned unexpected JSON: {fres.stdout[:200]}"

        symlink_qq = WORK / "qq_symlink"
        symlink_qq.symlink_to(PREFIX / "bin" / "qq")
        fres_sym = run([str(symlink_qq), "find", "parse decimal", "--json"], cwd=WORK, env=env_no_std)
        fdata_sym = json.loads(fres_sym.stdout)
        assert isinstance(fdata_sym, list) and len(fdata_sym) > 0, f"symlink qq find failed: {fres_sym.stdout}"
        if (PREFIX / "bin" / "qq-a64").exists():
            a64_ver = run([str(PREFIX / "bin" / "qq-a64"), "--version"], cwd=WORK, env=env_no_std)
            assert a64_ver.stdout.strip().startswith("qq "), f"bad qq-a64 --version: {a64_ver.stdout!r}"
            a64_find = run([str(PREFIX / "bin" / "qq-a64"), "find", "parse decimal", "--json"], cwd=WORK, env=env_no_std)
            assert json.loads(a64_find.stdout), "qq-a64 find failed with QQ_STD unset"
        checks_passed += 1

        # 8) Verify `qq init app` -> `qq check`, `qq build --release`, execute binary, `qq test`, `qq safety --json`
        run(["qq", "init", "app"], cwd=WORK, env=env_path)
        app_dir = WORK / "app"
        assert (app_dir / "qq.toml").is_file() and (app_dir / "src" / "main.qq").is_file()

        # First verify untouched scaffold builds, runs, checks, and passes safety
        run(["qq", "check"], cwd=app_dir, env=env_path)
        out_bin = app_dir / "app_rel"
        run(["qq", "build", "--release", "-o", str(out_bin)], cwd=app_dir, env=env_path)
        exec_res = run([str(out_bin)], cwd=app_dir, env=env_no_std)
        assert exec_res.stdout.strip() == "hi", f"unexpected scaffold output: {exec_res.stdout!r}"
        assert run([str(out_bin), "qq"], cwd=app_dir, env=env_no_std).stdout.strip() == "qq"
        starter = run(["qq", "d", "--affected", "message"], cwd=app_dir, env=env_path)
        assert starter.stdout.strip() == "ok 1", f"unexpected starter test output: {starter.stdout!r}"

        # Now import std/math + add a unit test in src/main.qq to prove installed prefix/std works for build & test!
        (app_dir / "src" / "main.qq").write_text(
            "import std/math\n\n"
            "main() uses io:\n"
            " v = math.sqrt(math.f64_from_bits(0x3ff0_0000_0000_0003))\n"
            " print_u(math.f64_bits(v))\n\n"
            'test "installed std math sqrt":\n'
            " assert(math.f64_bits(math.sqrt(math.f64_from_bits(0x3ff0_0000_0000_0003))) == 0x3ff0_0000_0000_0001)\n"
            " assert(math.sqrt_f32(4.0) == 2.0)\n",
            encoding="utf-8",
        )
        run(["qq", "check"], cwd=app_dir, env=env_path)
        run(["qq", "build", "--release", "-o", str(out_bin)], cwd=app_dir, env=env_path)
        exec_math = run([str(out_bin)], cwd=app_dir, env=env_no_std)
        assert exec_math.stdout.strip() == str(0x3FF0_0000_0000_0001), (
            f"unexpected math binary output: {exec_math.stdout!r}"
        )

        test_res = run(["qq", "test"], cwd=app_dir, env=env_path)
        assert "1 passed" in test_res.stdout or "ok 1" in test_res.stdout, (
            f"unexpected qq test output: {test_res.stdout!r}"
        )

        saf_res = run(["qq", "safety", "--json"], cwd=app_dir, env=env_path)
        saf = json.loads(saf_res.stdout)
        assert saf.get("ok") is True, f"qq safety --json not ok: {saf}"
        assert saf.get("root_unsafe_blocks", -1) == 0, f"expected 0 root_unsafe_blocks in app: {saf}"
        assert saf.get("possible_leaks", -1) == 0, f"expected 0 leaks in app: {saf}"
        checks_passed += 1

        # 9) Verify opt-in --modify-path (idempotent add + clean remove on isolated FAKE_HOME)
        run(
            ["sh", str(INSTALL_SH), "--prefix", str(PREFIX), "--modify-path"],
            cwd=ROOT,
            env=base_env(),
        )
        zshrc_after_1 = (FAKE_HOME / ".zshrc").read_text(encoding="utf-8")
        assert f'export PATH="{PREFIX}/bin:$PATH"' in zshrc_after_1
        # Re-run --modify-path to verify idempotence (no duplicate block)
        run(
            ["sh", str(INSTALL_SH), "--prefix", str(PREFIX), "--modify-path"],
            cwd=ROOT,
            env=base_env(),
        )
        zshrc_after_2 = (FAKE_HOME / ".zshrc").read_text(encoding="utf-8")
        assert zshrc_after_2 == zshrc_after_1, "--modify-path was not idempotent"
        # Uninstall with --modify-path removes both prefix and rc block cleanly
        run(
            ["sh", str(INSTALL_SH), "--prefix", str(PREFIX), "--uninstall", "--modify-path"],
            cwd=ROOT,
            env=base_env(),
        )
        assert not PREFIX.exists(), f"--uninstall left behind {PREFIX}"
        zshrc_after_un = (FAKE_HOME / ".zshrc").read_text(encoding="utf-8")
        assert "qq installer" not in zshrc_after_un and "export FOO=bar" in zshrc_after_un
        checks_passed += 1

        # 10) Verify plain install + plain --uninstall + idempotent second --uninstall + safety guards
        PREFIX.mkdir()
        license_file = PREFIX / "LICENSE"
        # Even an identical license can belong to an unrelated project.
        shutil.copyfile(ROOT / "LICENSE", license_file)
        run(["sh", str(INSTALL_SH), "--prefix", str(PREFIX)], cwd=ROOT, env=base_env(), expect_rc=1)
        assert license_file.read_bytes() == (ROOT / "LICENSE").read_bytes() and not (PREFIX / "bin").exists()
        license_file.unlink()
        run(["sh", str(INSTALL_SH), "--prefix", str(PREFIX)], cwd=ROOT, env=base_env())
        assert PREFIX.exists()
        run(["sh", str(INSTALL_SH), "--prefix", str(PREFIX), "--uninstall"], cwd=ROOT, env=base_env())
        assert not PREFIX.exists(), f"plain --uninstall left behind {PREFIX}"
        # Second --uninstall is idempotent
        run(["sh", str(INSTALL_SH), "--prefix", str(PREFIX), "--uninstall"], cwd=ROOT, env=base_env())
        # Safety guards: refuse / and refuse non-qq directory
        run(["sh", str(INSTALL_SH), "--prefix", "/", "--uninstall"], cwd=ROOT, env=base_env(), expect_rc=1)
        NON_QQ_DIR.mkdir(parents=True, exist_ok=True)
        (NON_QQ_DIR / "keep.txt").write_text("precious", encoding="utf-8")
        run(
            ["sh", str(INSTALL_SH), "--prefix", str(NON_QQ_DIR), "--uninstall"],
            cwd=ROOT,
            env=base_env(),
            expect_rc=1,
        )
        assert (NON_QQ_DIR / "keep.txt").read_text(encoding="utf-8") == "precious"
        checks_passed += 1

        check_source_build()
        checks_passed += 1

    finally:
        SANDBOX.cleanup()

    elapsed = time.perf_counter() - t0
    print(f"=== qq scripts/install.sh Verification ({elapsed:.2f}s) ===")
    print(f"PASS: {checks_passed}/11 end-to-end installer, PATH/symlink std/ discovery, workflow & uninstall checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
