#!/usr/bin/env python3
"""Check pkg-config and pkgconf fallback behavior with fake tool installations."""
import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(qq: Path, args: list[str], cwd: Path, env: dict[str, str], code: int = 0):
    p = subprocess.run([str(qq), *args], cwd=cwd, env=env, text=True, capture_output=True, timeout=60)
    assert p.returncode == code, (args, p.returncode, p.stdout, p.stderr)
    return p


def check_text_output(qq: Path, compiler: str, linker: str) -> None:
    with tempfile.TemporaryDirectory(prefix="qq-link-pkg-config-text-") as tmp:
        base = Path(tmp)
        root = base / "app"
        root.mkdir()
        manifest = root / "qq.toml"
        manifest.write_text('[link]\npkg_config = ["probe"]\n')
        (root / "main.qq").write_text("main() int: 0\n")
        tools = base / "tools"
        tools.mkdir()
        (tools / "clang").symlink_to(Path(compiler).resolve())
        (tools / "ld").symlink_to(Path(linker).resolve())
        config = dict(os.environ, PATH=str(tools), QQ_HOME=str(base / "home"),
                      QQ_CACHE=str(base / "cache"), QQ_STD=str(ROOT / "std"))
        build = ["build", "-t", "native", "main.qq", "-o", str(base / "out")]
        primary, fallback = tools / "pkg-config", tools / "pkgconf"
        marker = base / "pkgconf-ran"
        fallback.write_text(f'#!/bin/sh\nprintf x > "{marker}"\nprintf "%b" \'-Iinclude-\\0377\\n\'\n')
        fallback.chmod(0o755)

        primary.write_text("#!/bin/sh\nprintf '%s\\n' '-Llib-é'\n", encoding="utf-8")
        primary.chmod(0o755)
        run(qq, build, root, config)
        primary.write_text("#!/bin/sh\nprintf '%b' '-Llib-\\0377\\n'\n")
        p = run(qq, build, root, config, 1)
        assert "link_pkg_config_io" in p.stderr and not marker.exists(), p.stderr

        primary.unlink()
        manifest.write_text('[link]\nc_sources = ["native.c"]\npkg_config_headers = ["probe"]\n')
        (root / "native.c").write_text("int qq_text_probe(void) { return 0; }\n")
        p = run(qq, build, root, config, 1)
        assert "link_pkg_config_io" in p.stderr and marker.exists(), p.stderr


def check(qq: Path, *, require_native_tools: bool = False) -> None:
    compiler = shutil.which("clang")
    linker = shutil.which("ld")
    if require_native_tools and not (compiler and linker):
        raise SystemExit("paired pkg-config checks require clang and ld")
    if shutil.which("pkg-config") or shutil.which("pkgconf"):
        with tempfile.TemporaryDirectory(prefix="qq-link-header-only-") as tmp:
            root = Path(tmp)
            env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"),
                       QQ_STD=str(ROOT / "std"), PKG_CONFIG_LIBDIR=str(root), PKG_CONFIG_PATH="")
            (root / "qq.toml").write_text('[link]\npkg_config = ["qq-headers"]\n')
            (root / "qq-headers.pc").write_text(
                "Name: qq-headers\nDescription: Header-only C package\nVersion: 1.0.0\nLibs:\n"
            )
            (root / "main.qq").write_text("main() int: 0\n")
            run(qq, ["run", "-t", "native", "main.qq"], root, env)

    if compiler and linker:
        check_text_output(qq, compiler, linker)
        with tempfile.TemporaryDirectory(prefix="qq-link-pkgconf-fallback-") as tmp:
            root = Path(tmp)
            env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
            (root / "qq.toml").write_text('[link]\npkg_config = ["probe"]\n')
            (root / "src").mkdir()
            (root / "src" / "main.qq").write_text("main() int: 0\n")
            fake_bin = root / "fake-bin"
            fake_bin.mkdir()
            (fake_bin / "clang").symlink_to(Path(compiler).resolve())
            (fake_bin / "ld").symlink_to(Path(linker).resolve())
            marker = root / "pkgconf-ran"
            pkgconf = fake_bin / "pkgconf"
            pkgconf.write_text(f'#!/bin/sh\nprintf x > "{marker}"\nprintf "%s\\n" "-lm"\n')
            pkgconf.chmod(0o755)
            fallback_env = dict(env, PATH=str(fake_bin))
            run(qq, ["build", "-t", "native", "-o", str(root / "fallback")], root, fallback_env)
            assert marker.exists(), "pkgconf fallback was not queried"

        with tempfile.TemporaryDirectory(prefix="qq-link-pkg-config-unlaunchable-") as tmp:
            root = Path(tmp)
            env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
            (root / "qq.toml").write_text('[link]\npkg_config = ["probe"]\n')
            (root / "src").mkdir()
            (root / "src" / "main.qq").write_text("main() int: 0\n")
            fake_bin = root / "fake-bin"
            fake_bin.mkdir()
            (fake_bin / "clang").symlink_to(Path(compiler).resolve())
            (fake_bin / "ld").symlink_to(Path(linker).resolve())
            unavailable_pkg_config = fake_bin / "pkg-config"
            unavailable_pkg_config.write_text("#!/bin/sh\nexit 8\n")
            unavailable_pkg_config.chmod(0o644)
            marker = root / "pkgconf-ran"
            pkgconf = fake_bin / "pkgconf"
            pkgconf.write_text(f'#!/bin/sh\nprintf x > "{marker}"\nprintf "%s\\n" "-lm"\n')
            pkgconf.chmod(0o755)
            fallback_env = dict(env, PATH=str(fake_bin))
            run(qq, ["build", "-t", "native", "-o", str(root / "fallback")], root, fallback_env)
            assert marker.exists(), "pkgconf did not replace an unlaunchable pkg-config"

    with tempfile.TemporaryDirectory(prefix="qq-link-pkg-config-failure-") as tmp:
        root = Path(tmp)
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
        (root / "qq.toml").write_text('[link]\npkg_config = ["probe"]\n')
        (root / "src").mkdir()
        (root / "src" / "main.qq").write_text("main() int: 0\n")
        fake_bin = root / "fake-bin"
        fake_bin.mkdir()
        marker = root / "pkgconf-should-not-run"
        pkg_config = fake_bin / "pkg-config"
        pkg_config.write_text("#!/bin/sh\nprintf '%b' '-Llib-\\0377\\n'\nexit 7\n")
        pkg_config.chmod(0o755)
        pkgconf = fake_bin / "pkgconf"
        pkgconf.write_text(f'#!/bin/sh\nprintf x > "{marker}"\nprintf "%s\\n" "-lm"\n')
        pkgconf.chmod(0o755)
        failed_env = dict(env, PATH=str(fake_bin))
        p = run(qq, ["build", "-t", "native", "-o", str(root / "failed")], root, failed_env, 1)
        assert "link_pkg_config_failed:probe" in p.stderr, p.stderr
        assert not marker.exists(), "pkgconf masked a launched pkg-config failure"

    with tempfile.TemporaryDirectory(prefix="qq-link-pkgconf-failure-") as tmp:
        root = Path(tmp)
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
        (root / "qq.toml").write_text('[link]\npkg_config = ["probe"]\n')
        (root / "src").mkdir()
        (root / "src" / "main.qq").write_text("main() int: 0\n")
        fake_bin = root / "fake-bin"
        fake_bin.mkdir()
        marker = root / "pkgconf-ran"
        pkgconf = fake_bin / "pkgconf"
        pkgconf.write_text(f'#!/bin/sh\nprintf x > "{marker}"\nexit 9\n')
        pkgconf.chmod(0o755)
        failed_env = dict(env, PATH=str(fake_bin))
        p = run(qq, ["build", "-t", "native", "-o", str(root / "failed")], root, failed_env, 1)
        assert "link_pkg_config_failed:probe" in p.stderr, p.stderr
        assert marker.exists(), "pkgconf fallback was not launched"

    with tempfile.TemporaryDirectory(prefix="qq-link-pkg-tools-missing-") as tmp:
        root = Path(tmp)
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"), PATH="")
        (root / "qq.toml").write_text('[link]\npkg_config = ["probe"]\n')
        (root / "src").mkdir()
        (root / "src" / "main.qq").write_text("main() int: 0\n")
        p = run(qq, ["build", "-t", "native", "-o", str(root / "missing")], root, env, 1)
        assert "link_pkg_config_unavailable:probe" in p.stderr, p.stderr


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq")
    parser.add_argument("--qqc", type=Path, help="also check an isolated Stage 0 compiler")
    args = parser.parse_args()
    if args.qqc is not None:
        if not all(tool.is_file() for tool in (args.qq, args.qqc)):
            parser.error("both compiler paths must name files")
        if args.qq.samefile(args.qqc):
            parser.error("need distinct Stage 0 and Selfhost compilers")
        check(args.qqc.resolve(), require_native_tools=True)
    check(args.qq.resolve(), require_native_tools=args.qqc is not None)
    print("PASS pkg-config fallback and failure diagnostics")
