#!/usr/bin/env python3
"""Check declared link metadata, transitive native linking, and pkg-config filtering."""
import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from pkg_test_cases import require_cases

ROOT = Path(__file__).resolve().parents[1]


def run(qq: Path, args: list[str], cwd: Path, env: dict[str, str], code: int = 0):
    p = subprocess.run([str(qq), *args], cwd=cwd, env=env, text=True, capture_output=True, timeout=60)
    assert p.returncode == code, (args, p.returncode, p.stdout, p.stderr)
    assert not p.stderr or code != 0, (args, p.stdout, p.stderr)
    return p


def check(qq: Path) -> None:
    pkg_config = shutil.which("pkg-config")
    has_sqlite = bool(
        pkg_config
        and subprocess.run([pkg_config, "--exists", "sqlite3"], check=False, capture_output=True).returncode == 0
    )
    if has_sqlite:
        with tempfile.TemporaryDirectory(prefix="qq-link-") as tmp:
            root = Path(tmp)
            app = root / "app"
            lib = root / "db"
            app.mkdir()
            lib.mkdir()
            (app / "src").mkdir()
            env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
            (app / "qq.toml").write_text(
                'name = "link-app"\nversion = "0.1.0"\nentry = "src/main.qq"\n'
                '[deps]\ndb = { path = "../db" }\n[allow-unsafe]\ndb = ["extern"]\n'
            )
            (lib / "qq.toml").write_text(
                'name = "db"\nversion = "0.1.0"\n[link]\npkg_config = ["sqlite3"]\n'
            )
            (app / "src" / "main.qq").write_text(
                'extern "sqlite3_libversion_number" sqlite_version() i32 uses io\n'
                'main() i32 uses io mem:\n'
                ' if sqlite_version() < 3_000_000: return 1\n'
                ' 0\n'
            )

            synced = json.loads(run(qq, ["sync", "--json"], app, env).stdout)
            assert synced["ok"] is True and synced["n"] == 1, synced
            verified = json.loads(run(qq, ["pkg-verify", "--json"], app, env).stdout)
            assert verified == {"ok": True, "n": 1}, verified
            safety = json.loads(run(qq, ["safety", "--json", "src/main.qq"], app, env).stdout)
            assert safety["ok"] and safety["extern"] >= 1, safety
            assert safety["native_link"] == [{"package": "db", "libs": [], "pkg_config": ["sqlite3"], "search": []}], safety
            assert safety["root_unsafe_blocks"] == 0 and safety["possible_leaks"] == 0, safety
            output = app / "linked-app"
            run(qq, ["build", "-t", "native", "-o", str(output)], app, env)
            run(output, [], app, env)

        with tempfile.TemporaryDirectory(prefix="qq-link-workspace-") as tmp:
            root = Path(tmp)
            app = root / "apps" / "app"
            app.mkdir(parents=True)
            (root / "qq.toml").write_text('[workspace]\nmembers = ["apps/app"]\n')
            (app / "qq.toml").write_text(
                'name = "workspace-link"\nversion = "0.1.0"\nentry = "main.qq"\n'
                '[link]\npkg_config = ["sqlite3"]\n'
            )
            (app / "main.qq").write_text(
                'extern "sqlite3_libversion_number" sqlite_version() i32 uses io\n'
                'main() i32 uses io mem:\n'
                ' if sqlite_version() < 3_000_000: return 1\n'
                ' 0\n'
            )
            env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
            verified = json.loads(run(qq, ["pkg-verify", "--json"], app, env).stdout)
            assert verified == {"ok": True, "n": 0}, verified
            output = app / "workspace-linked"
            run(qq, ["build", "-t", "native", "-o", str(output)], app, env)
            run(output, [], app, env)

        with tempfile.TemporaryDirectory(prefix="qq-link-workspace-transitive-") as tmp:
            root = Path(tmp)
            app = root / "apps" / "app"
            middle = root / "libs" / "middle"
            leaf = root / "libs" / "leaf"
            for package in (app, middle, leaf):
                package.mkdir(parents=True)
            (root / "qq.toml").write_text(
                '[workspace]\nmembers = ["apps/app", "libs/middle", "libs/leaf"]\n'
            )
            (app / "qq.toml").write_text(
                'name = "transitive-link-app"\nversion = "0.1.0"\nentry = "src/main.qq"\n'
                '[deps]\nmiddle = { path = "../../libs/middle" }\n[allow-unsafe]\nleaf = ["extern"]\n'
            )
            (middle / "qq.toml").write_text(
                'name = "middle"\nversion = "0.1.0"\n'
                '[deps]\nleaf = { path = "../leaf" }\n'
            )
            (leaf / "qq.toml").write_text('name = "leaf"\nversion = "0.1.0"\n')
            (app / "src").mkdir()
            source = app / "src" / "main.qq"
            source.write_text(
                'import middle\n'
                'extern "sqlite3_libversion_number" sqlite_version() i32 uses io\n'
                'main() i32 uses io mem:\n'
                ' if sqlite_version() < 3_000_000: return 1\n'
                ' if middle.value() != 8: return 2\n'
                ' 0\n'
            )
            (middle / "lib.qq").write_text("import leaf\nvalue() int: leaf.value()\n")
            leaf_source = leaf / "lib.qq"
            leaf_source.write_text("value() int: 7\n")
            env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
            synced = json.loads(run(qq, ["sync", "--json"], app, env).stdout)
            assert synced["ok"] and synced["n"] == 2, synced
            leaf_source.write_text("value() int: 8\n")
            (leaf / "qq.toml").write_text(
                'name = "leaf"\nversion = "0.1.0"\n[link]\npkg_config = ["sqlite3"]\n'
            )
            output = app / "relative-linked"
            run(qq, ["build", "-t", "native", "-o", str(output), "src/main.qq"], app, env)
            run(output, [], app, env)
            absolute_output = app / "absolute-linked"
            run(qq, ["build", "-t", "native", "-o", str(absolute_output), str(source)], root, env)
            run(absolute_output, [], app, env)

        with tempfile.TemporaryDirectory(prefix="qq-link-test-roots-") as tmp:
            root = Path(tmp)
            env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
            files = []
            for name in ("one", "two"):
                project = root / name
                (project / "src").mkdir(parents=True)
                (project / "qq.toml").write_text(
                    f'name = "{name}"\nversion = "0.1.0"\n[link]\npkg_config = ["sqlite3"]\n'
                )
                source = project / "src" / "main.qq"
                source.write_text(
                    'extern "sqlite3_libversion_number" sqlite_version() i32 uses io\n'
                    'version_ok() bool uses io mem: sqlite_version() >= 3_000_000\n'
                    'test "native test root receives link metadata":\n'
                    ' assert(version_ok())\n'
                )
                files.append(str(source))
            result = run(qq, ["test", "--json", "-t", "native", *files], root, env=env)
            require_cases(result, files, "native test root receives link metadata")
    else:
        print("SKIP transitive SQLite link requires pkg-config sqlite3")

    invalid_manifests = [
        ('link = "sqlite3"\n', "link_bad_table"),
        ('link.libs = ["sqlite3"]\n', "link_bad_table"),
        ('[[link]]\nlibs = ["sqlite3"]\n', "link_bad_table"),
        ('[link.extra]\nlibs = ["sqlite3"]\n', "link_bad_table"),
        ('[link]\nlibs = ["-Wl,--whole-archive"]\n', "link_bad_libs:-Wl,--whole-archive"),
        ('[link]\nlibs = ["same", "same"]\n', "link_duplicate_libs:same"),
        ('[link]\nsearch = ["lib", "lib"]\n', "link_duplicate_search:lib"),
        ('[link]\npkg_config = ["foo", "foo"]\n', "link_duplicate_pkg_config:foo"),
        ('[link]\npkg_config = ["-c"]\n', "link_bad_pkg_config:-c"),
        ('[link]\nsearch = ["-fplugin=bad.so"]\n', "link_bad_search:-fplugin=bad.so"),
        ('[link]\nbuild = "./configure"\n', "link_unknown_key:build"),
        ('[link]\nlibs = []\n', "link_empty"),
    ]
    with tempfile.TemporaryDirectory(prefix="qq-link-verify-") as tmp:
        root = Path(tmp)
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
        for body, expected in invalid_manifests:
            (root / "qq.toml").write_text(body)
            p = run(qq, ["pkg-verify", "--json"], root, env, 1)
            assert json.loads(p.stdout) == {"ok": False, "err": expected}, p.stdout

    with tempfile.TemporaryDirectory(prefix="qq-link-dep-verify-") as tmp:
        root = Path(tmp)
        app = root / "app"
        dep = root / "dep"
        app.mkdir()
        dep.mkdir()
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
        (app / "qq.toml").write_text(
            'name = "verify-app"\nversion = "0.1.0"\n[deps]\ndep = { path = "../dep" }\n'
        )
        (dep / "qq.toml").write_text(
            'name = "dep"\nversion = "0.1.0"\nsrc = "src"\n[link]\nlibs = ["-Wl,--whole-archive"]\n'
        )
        (dep / "src").mkdir()
        (dep / "src" / "lib.qq").write_text("dep_value() int: 1\n")
        p = run(qq, ["sync", "--json"], app, env, 1)
        assert json.loads(p.stdout) == {
            "ok": False,
            "err": "link_bad_libs:-Wl,--whole-archive",
        }, p.stdout

    with tempfile.TemporaryDirectory(prefix="qq-link-unlocked-") as tmp:
        root = Path(tmp)
        app = root / "app"
        dep = root / "dep"
        app.mkdir()
        dep.mkdir()
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
        (app / "qq.toml").write_text(
            'name = "unlocked-app"\nversion = "0.1.0"\nentry = "main.qq"\n[deps]\ndep = { path = "../dep" }\n'
        )
        (dep / "qq.toml").write_text(
            'name = "dep"\nversion = "0.1.0"\n[link]\nlibs = ["sqlite3"]\n'
        )
        (app / "main.qq").write_text("main() int: 0\n")
        p = run(qq, ["build", "-t", "native", "-o", str(root / "unlocked")], app, env, 1)
        assert "missing_lock" in p.stderr, p.stderr

    with tempfile.TemporaryDirectory(prefix="qq-link-dev-dep-") as tmp:
        root = Path(tmp)
        app = root / "apps" / "app"
        fixture = root / "tools" / "fixture"
        app.mkdir(parents=True)
        fixture.mkdir(parents=True)
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
        (root / "qq.toml").write_text(
            '[workspace]\nmembers = ["apps/app", "tools/fixture"]\n'
        )
        (app / "qq.toml").write_text(
            'name = "dev-link-app"\nversion = "0.1.0"\nentry = "main.qq"\n'
            '[dev-deps]\nfixture = { path = "../../tools/fixture" }\n[allow-unsafe]\nfixture = ["extern"]\n'
        )
        (app / "main.qq").write_text("main() int: 0\n")
        (fixture / "qq.toml").write_text(
            'name = "fixture"\nversion = "0.1.0"\n'
            '[link]\npkg_config = ["untrusted"]\n'
        )
        (fixture / "src").mkdir()
        (fixture / "src" / "lib.qq").write_text("fixture() int: 1\n")
        run(qq, ["sync", "--json"], app, env)
        verified = json.loads(run(qq, ["pkg-verify", "--json"], app, env).stdout)
        assert verified == {"ok": True, "n": 1}, verified
        fake_bin = root / "fake-bin"
        fake_bin.mkdir()
        marker = root / "pkg-config-ran"
        fake_pkg_config = fake_bin / "pkg-config"
        fake_pkg_config.write_text(
            f'#!/bin/sh\ntouch "{marker}"\nprintf "%s\\n" "-Wl,--whole-archive"\n'
        )
        fake_pkg_config.chmod(0o755)
        build_env = dict(env, PATH=f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}")
        output = app / "plain-build"
        run(qq, ["build", "-t", "native", "-o", str(output)], app, build_env)
        run(output, [], app, build_env)
        assert not marker.exists(), "ordinary build queried a dev-only link dependency"
        run(qq, ["pkg-verify", "--json"], app, build_env)
        default = json.loads(run(qq, ["safety", "--json"], app, build_env).stdout)
        assert "native_link" not in default and not default["reachable_externs"], default
        (app / "probe.qq").write_text(
            'import fixture\n'
            'extern "fixture_version" version() i32 uses io\n'
            'main() int: 0\n'
            'test "uses the test library": assert(fixture.fixture() == 1 && version() > 0)\n'
        )
        args = ["safety", "--tests", "--json", "probe.qq"]
        report = json.loads(run(qq, args, app, build_env).stdout)
        assert report["native_link"] == [
            {"package": "fixture", "libs": [], "pkg_config": ["untrusted"], "search": []}
        ], report
        assert [item["c_name"] for item in report["reachable_externs"]] == ["fixture_version"], report
        plain = run(qq, ["safety", "--tests", "probe.qq"], app, build_env)
        assert 'reachable_extern=1 ' in plain.stdout and '"package":"fixture"' in plain.stdout, plain.stdout
        other = str(fixture / "src" / "lib.qq")
        for sources in (["probe.qq", other], [other, "probe.qq"]):
            mixed = run(qq, ["safety", "--tests", "--json", *sources], app, build_env, 2)
            assert "one project" in json.loads(mixed.stdout)["errors"][0]["msg"], mixed
        manifest = app / "qq.toml"
        manifest.write_text(manifest.read_text().split("[allow-unsafe]")[0])
        denied = json.loads(run(qq, args, app, build_env, 1).stdout)
        assert not denied["ok"] and denied["link_error"] == "link_requires_extern:fixture", denied
        assert not marker.exists(), "a static test audit executed pkg-config"

    with tempfile.TemporaryDirectory(prefix="qq-link-flags-") as tmp:
        root = Path(tmp)
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
        (root / "qq.toml").write_text('[link]\npkg_config = ["untrusted"]\n')
        (root / "src").mkdir()
        (root / "src" / "main.qq").write_text("main() int: 0\n")
        fake_bin = root / "fake-bin"
        fake_bin.mkdir()
        fake_pkg_config = fake_bin / "pkg-config"
        marker = root / "pkg-config-ran"
        fake_pkg_config.write_text(
            f'#!/bin/sh\ntouch "{marker}"\nprintf "%s\\n" "-Wl,--whole-archive"\n'
        )
        fake_pkg_config.chmod(0o755)
        bad_env = dict(env, PATH=f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}")
        run(qq, ["pkg-verify", "--json"], root, bad_env)
        safety = json.loads(run(qq, ["safety", "--json", "src/main.qq"], root, bad_env).stdout)
        assert safety["native_link"][0]["pkg_config"] == ["untrusted"], safety
        assert not marker.exists(), "a static audit executed pkg-config"
        p = run(qq, ["build", "-t", "native", "-o", str(root / "bad")], root, bad_env, 1)
        assert "link_pkg_config_unsupported:-Wl,--whole-archive" in p.stderr, p.stderr
        assert marker.exists(), "build did not query pkg-config"

    compiler = shutil.which("clang")
    linker = shutil.which("ld")
    if compiler and linker:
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
        pkg_config.write_text("#!/bin/sh\nexit 7\n")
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
    check(parser.parse_args().qq.resolve())
    print("PASS pkg-verify link audit, transitive native linking, and pkg-config fallback diagnostics")
