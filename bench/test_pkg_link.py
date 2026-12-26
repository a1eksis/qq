#!/usr/bin/env python3
"""Check declared link metadata, transitive native linking, and pkg-config filtering."""
import argparse
import json
import os
import re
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


def check(qq: Path, qqc: Path) -> None:
    pkg_config = shutil.which("pkg-config")
    has_sqlite = bool(
        pkg_config
        and subprocess.run([pkg_config, "--exists", "sqlite3"], check=False, capture_output=True).returncode == 0
    )
    if has_sqlite:
        with tempfile.TemporaryDirectory(prefix="qq-link-") as tmp:
            root = Path(tmp)
            app = root / "app with spaces"
            lib = root / "db with spaces"
            app.mkdir()
            lib.mkdir()
            (app / "src").mkdir()
            (lib / "src").mkdir()
            (lib / "include headers").mkdir()
            (lib / "src" / "qq_bridge.c").write_text(
                '#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 201112L\n#error C11 required\n#endif\n'
                '#ifndef __OPTIMIZE__\n#error optimized bundle compile required\n#endif\n'
                '#include "qq_bridge.h"\nint qq_bridge_value(void) { return 7; }\n'
            )
            (lib / "include headers" / "qq_bridge.h").write_text("int qq_bridge_value(void);\n")
            marker = root / "build-script-ran"
            (lib / "build.rs").write_text(f'#!/bin/sh\ntouch "{marker}"\n')
            (lib / "build.rs").chmod(0o755)
            env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
            (app / "qq.toml").write_text(
                'name = "link-app"\nversion = "0.1.0"\nentry = "src/main.qq"\n'
                '[deps]\ndb = { path = "../db with spaces" }\n[allow-unsafe]\ndb = ["extern"]\n'
            )
            (lib / "qq.toml").write_text(
                'name = "db"\nversion = "0.1.0"\n[link]\npkg_config = ["sqlite3"]\n'
                'c_sources = ["src/qq_bridge.c"]\ninclude_dirs = ["include headers"]\n'
            )
            (app / "src" / "main.qq").write_text(
                'extern "sqlite3_libversion_number" sqlite_version() i32 uses io\n'
                'extern "qq_bridge_value" bridge_value() i32 uses io\n'
                'main() i32 uses io mem:\n'
                ' if sqlite_version() < 3_000_000: return 1\n'
                ' if bridge_value() != 7: return 2\n'
                ' 0\n'
            )

            synced = json.loads(run(qq, ["sync", "--json"], app, env).stdout)
            assert synced["ok"] is True and synced["n"] == 1, synced
            verified = json.loads(run(qq, ["pkg-verify", "--json"], app, env).stdout)
            assert verified == {"ok": True, "n": 1}, verified
            safety = json.loads(run(qq, ["safety", "--json", "src/main.qq"], app, env).stdout)
            assert safety["ok"] and safety["extern"] >= 1, safety
            assert safety["native_link"] == [{
                "package": "db", "libs": [], "pkg_config": ["sqlite3"], "search": [],
                "c_sources": ["src/qq_bridge.c"], "include_dirs": ["include headers"],
            }], safety
            assert safety["root_unsafe_blocks"] == 0 and safety["possible_leaks"] == 0, safety
            assert not marker.exists(), "package manager executed build.rs"
            output = app / "linked-app"
            run(qq, ["build", "-t", "native", "-o", str(output)], app, env)
            run(output, [], app, env)
            stage0_output = app / "linked-stage0"
            run(qqc, ["build", "-t", "native", "-o", str(stage0_output), "src/main.qq"], app, env)
            run(stage0_output, [], app, env)
            run(qq, ["vendor", "--json"], app, env)
            vendored = app / "vendor" / "db"
            assert (vendored / "src/qq_bridge.c").is_file() and (vendored / "include headers/qq_bridge.h").is_file()
            (vendored / "src/qq_bridge.c").write_text("int changed(void) { return 0; }\n")
            bad_vendor = run(qq, ["pkg-verify", "--json"], app, env, 1)
            assert json.loads(bad_vendor.stdout)["bad"][0]["err"] == "vendor_drift:db", bad_vendor.stdout
            (vendored / "src/qq_bridge.c").write_text(
                '#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 201112L\n#error C11 required\n#endif\n'
                '#ifndef __OPTIMIZE__\n#error optimized bundle compile required\n#endif\n'
                '#include "qq_bridge.h"\nint qq_bridge_value(void) { return 7; }\n'
            )
            assert json.loads(run(qq, ["pkg-verify", "--json"], app, env).stdout)["ok"]
            shutil.rmtree(app / "vendor")
            lock = (app / "qq.lock").read_bytes()
            (lib / "include headers" / "qq_bridge.h").write_text("int qq_bridge_value(void);\nint header_changed(void);\n")
            changed_header = run(qq, ["sync", "--json"], app, env)
            assert json.loads(changed_header.stdout)["ok"], changed_header.stdout
            header_lock = (app / "qq.lock").read_bytes()
            assert header_lock != lock
            locked_header = run(qq, ["sync", "--locked", "--json"], app, env)
            assert json.loads(locked_header.stdout)["ok"] and (app / "qq.lock").read_bytes() == header_lock
            (lib / "include headers" / "qq_bridge.h").write_text("int qq_bridge_value(void);\n")
            (lib / "src" / "qq_bridge.c").write_text('#include "qq_bridge.h"\nint qq_bridge_value(void) { return 8; }\n')
            changed = run(qq, ["sync", "--json"], app, env)
            assert json.loads(changed.stdout)["ok"], changed.stdout
            source_lock = (app / "qq.lock").read_bytes()
            assert source_lock != header_lock
            locked = run(qq, ["sync", "--locked", "--json"], app, env)
            assert json.loads(locked.stdout)["ok"] and (app / "qq.lock").read_bytes() == source_lock
            for compiler, name in ((qq, "selfhost"), (qqc, "stage0")):
                live_output = app / f"live-{name}"
                args = ["build", "-t", "native", "-o", str(live_output)]
                if compiler == qqc:
                    args.append("src/main.qq")
                run(compiler, args, app, env)
                run(live_output, [], app, env, 2)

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

        with tempfile.TemporaryDirectory(prefix="qq-link-test-c-source-cache-") as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
            (root / "main.qq").write_text(
                'extern "getpid" process_id() i32 uses io\n'
                'test "native driver uses bundled C source": assert(process_id() == 19)\n'
            )
            (root / "qq.toml").write_text('name = "cached-link-test"\nversion = "0.1.0"\n')
            initial = run(qq, ["test", "--json", "-t", "native", "main.qq"], root, env, 1)
            report = json.loads(initial.stdout)
            assert report["total"] == 1 and report["failed"] == 1, report
            assert report["cases"][0]["name"] == "native driver uses bundled C source", report
            (root / "bridge.c").write_text('#include "bridge.h"\nint getpid(void) { return 19; }\n')
            (root / "include" / "bridge.h").write_text("int getpid(void);\n")
            (root / "qq.toml").write_text(
                'name = "cached-link-test"\nversion = "0.1.0"\n'
                '[link]\nc_sources = ["bridge.c"]\ninclude_dirs = ["include"]\n'
            )
            result = run(qq, ["test", "--json", "-t", "native", "main.qq"], root, env)
            require_cases(result, ["main.qq"], "native driver uses bundled C source")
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
        ('[link]\nc_sources = ["../outside.c"]\n', "link_bad_c_sources:../outside.c"),
        ('[link]\nc_sources = ["/tmp/source.c"]\n', "link_bad_c_sources:/tmp/source.c"),
        ('[link]\nc_sources = ["C:/source.c"]\n', "link_bad_c_sources:C:/source.c"),
        ('[link]\nc_sources = ["@response.c"]\n', "link_bad_c_sources:@response.c"),
        ('[link]\nc_sources = ["-response.c"]\n', "link_bad_c_sources:-response.c"),
        ('[link]\nc_sources = ["src/-response.c"]\n', "link_bad_c_sources:src/-response.c"),
        ('[link]\nc_sources = ["src/name@response.c"]\n', "link_bad_c_sources:src/name@response.c"),
        ('[link]\nc_sources = [".ENV/bridge.c"]\n', "link_bad_c_sources:.ENV/bridge.c"),
        ('[link]\nc_sources = [".c"]\n', "link_bad_c_sources:.c"),
        ('[link]\nc_sources = ["src\\\\source.c"]\n', r"link_bad_c_sources:src\source.c"),
        ('[link]\nc_sources = ["target/source.c"]\n', "link_bad_c_sources:target/source.c"),
        ('[link]\nc_sources = ["source.cc"]\n', "link_bad_c_sources:source.cc"),
        ('[link]\ninclude_dirs = ["../include"]\n', "link_bad_include_dirs:../include"),
        ('[link]\ninclude_dirs = ["@response"]\n', "link_bad_include_dirs:@response"),
        ('[link]\ninclude_dirs = ["include/@response"]\n', "link_bad_include_dirs:include/@response"),
        ('[link]\ninclude_dirs = ["include", "include"]\n', "link_duplicate_include_dirs:include"),
        ('[link]\nbuild = "./configure"\n', "link_unknown_key:build"),
        ('[link]\nc_sources = []\n', "link_empty"),
        ('[link]\nlibs = []\n', "link_empty"),
    ]
    with tempfile.TemporaryDirectory(prefix="qq-link-verify-") as tmp:
        root = Path(tmp)
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
        for body, expected in invalid_manifests:
            (root / "qq.toml").write_text(body)
            p = run(qq, ["pkg-verify", "--json"], root, env, 1)
            assert json.loads(p.stdout) == {"ok": False, "err": expected}, p.stdout

    with tempfile.TemporaryDirectory(prefix="qq-link-bundled-paths-") as tmp:
        root = Path(tmp)
        (root / "src").mkdir(); (root / "include").mkdir()
        (root / "src/bridge.c").write_text("int bridge(void) { return 1; }\n")
        (root / "include/bridge.h").write_text("int bridge(void);\n")
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
        (root / "qq.toml").write_text('[link]\nc_sources = ["src/bridge.c"]\ninclude_dirs = ["include"]\n')
        assert json.loads(run(qq, ["pkg-verify", "--json"], root, env).stdout) == {"ok": True, "n": 0}
        (root / "bridge.c").write_text("int root_bridge(void) { return 1; }\n")
        (root / ".git").symlink_to(root / "src", target_is_directory=True)
        (root / "qq.lock").write_text("# workspace lock\n")
        (root / "qq.toml").write_text('[link]\nc_sources = ["src/bridge.c"]\n')
        p = run(qq, ["pkg-verify", "--json"], root, env, 1)
        assert json.loads(p.stdout)["err"].startswith("symlink:"), p.stdout
        (root / ".git").unlink()
        (root / "src/.git").mkdir()
        (root / "src/.git/hidden.h").write_text("int hidden(void);\n")
        p = run(qq, ["pkg-verify", "--json"], root, env, 1)
        assert json.loads(p.stdout)["err"].startswith("link_unhashed_input:"), p.stdout
        (root / "src/.git/hidden.h").unlink()
        (root / "src/.git").rmdir()
        (root / "qq.lock").unlink()
        (root / "qq.toml").write_text('[link]\nc_sources = ["src/bridge.c"]\ninclude_dirs = ["include"]\n')
        assert json.loads(run(qq, ["pkg-verify", "--json"], root, env).stdout) == {"ok": True, "n": 0}
        (root / "bridge.c").unlink()
        (root / "qq.toml").write_text('[link]\nc_sources = ["src/bridge.c"]\ninclude_dirs = ["include"]\n')
        for field, path in (("c_sources", "src/missing.c"), ("include_dirs", "missing")):
            (root / "qq.toml").write_text(f'[link]\n{field} = ["{path}"]\n')
            p = run(qq, ["pkg-verify", "--json"], root, env, 1)
            assert json.loads(p.stdout)["err"].startswith("missing:"), p.stdout
        outside = root / "outside.c"; outside.write_text("int outside(void);\n")
        (root / "src/link.c").symlink_to(outside)
        (root / "qq.toml").write_text('[link]\nc_sources = ["src/link.c"]\n')
        p = run(qq, ["pkg-verify", "--json"], root, env, 1)
        assert json.loads(p.stdout)["err"].startswith("symlink:"), p.stdout
        (root / "src/link.c").unlink()
        source_ignored = root / "src" / "target"
        source_ignored.mkdir()
        (source_ignored / "hidden.h").write_text("int hidden(void);\n")
        (root / "qq.toml").write_text('[link]\nc_sources = ["src/bridge.c"]\n')
        p = run(qq, ["pkg-verify", "--json"], root, env, 1)
        assert json.loads(p.stdout)["err"].startswith("link_unhashed_input:"), p.stdout
        (source_ignored / "hidden.h").unlink(); source_ignored.rmdir()
        (root / "include-link").symlink_to(root / "include", target_is_directory=True)
        (root / "qq.toml").write_text('[link]\ninclude_dirs = ["include-link"]\n')
        p = run(qq, ["pkg-verify", "--json"], root, env, 1)
        assert json.loads(p.stdout)["err"].startswith("symlink:"), p.stdout
        (root / "include-link").unlink()
        nested = root / "include" / "nested"
        nested.mkdir()
        nested_link = nested / "outside.h"
        nested_link.symlink_to(root / "include" / "bridge.h")
        (root / "qq.toml").write_text('[link]\ninclude_dirs = ["include"]\n')
        p = run(qq, ["pkg-verify", "--json"], root, env, 1)
        assert json.loads(p.stdout)["err"].startswith("symlink:"), p.stdout
        nested_link.unlink(); nested.rmdir()
        ignored = root / "include" / "target"
        ignored.mkdir()
        (ignored / "hidden.h").write_text("int hidden(void);\n")
        p = run(qq, ["pkg-verify", "--json"], root, env, 1)
        assert json.loads(p.stdout)["err"].startswith("link_unhashed_input:"), p.stdout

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
        (dep / "src" / "dep.c").write_text("int dep(void) { return 1; }\n")
        (dep / "qq.toml").write_text(
            'name = "dep"\nversion = "0.1.0"\nsrc = "src"\n[link]\nc_sources = ["src/dep.c"]\n'
        )
        denied = run(qq, ["sync", "--json"], app, env, 1)
        assert json.loads(denied.stdout) == {"ok": False, "err": "link_requires_extern:dep"}, denied.stdout
        (app / "qq.toml").write_text(
            'name = "verify-app"\nversion = "0.1.0"\n[deps]\ndep = { path = "../dep" }\n'
            '[allow-unsafe]\ndep = ["extern"]\n'
        )
        assert json.loads(run(qq, ["sync", "--json"], app, env).stdout)["ok"]

    with tempfile.TemporaryDirectory(prefix="qq-link-unlocked-") as tmp:
        root = Path(tmp)
        app = root / "app"
        dep = root / "dep"
        app.mkdir()
        dep.mkdir()
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))
        (app / "qq.toml").write_text(
            'name = "unlocked-app"\nversion = "0.1.0"\nentry = "main.qq"\n[deps]\ndep = { path = "../dep" }\n'
            '[allow-unsafe]\ndep = ["extern"]\n'
        )
        (dep / "qq.toml").write_text(
            'name = "dep"\nversion = "0.1.0"\n[link]\nlibs = ["sqlite3"]\n'
        )
        (app / "main.qq").write_text("main() int: 0\n")
        p = run(qq, ["build", "-t", "native", "-o", str(root / "unlocked")], app, env, 1)
        assert "missing_lock" in p.stderr, p.stderr
        run(qq, ["sync", "--json"], app, env)
        lock = app / "qq.lock"
        text = lock.read_text()
        assert 'name = "dep"' in text
        lock.write_text(text.replace('name = "dep"', 'name = "other"', 1))
        for tool, tail in ((qq, []), (qqc, ["main.qq"])):
            args = ["build", "-t", "native", "-o", str(root / f"missing-{tool.name}")]
            p = run(tool, args + tail, app, env, 1)
            assert "not_locked:dep" in p.stdout + p.stderr, (tool, p.stdout, p.stderr)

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
            {"package": "fixture", "libs": [], "pkg_config": ["untrusted"], "search": [],
             "c_sources": [], "include_dirs": []}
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
        assert safety["native_link"][0]["pkg_config"] == ["untrusted"]
        assert safety["native_link"][0]["c_sources"] == [] and safety["native_link"][0]["include_dirs"] == [], safety
        assert not marker.exists(), "a static audit executed pkg-config"
        p = run(qq, ["build", "-t", "native", "-o", str(root / "bad")], root, bad_env, 1)
        assert "link_pkg_config_unsupported:-Wl,--whole-archive" in p.stderr, p.stderr
        assert marker.exists(), "build did not query pkg-config"

    from test_pkg_config_fallback import check as check_fallback
    from test_pkg_bundle_edges import check as check_bundle_edges
    from test_pkg_static_link_order import check as check_static_link_order

    check_fallback(qq)
    check_bundle_edges(qq, qqc)
    check_static_link_order(qq, qqc)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target" / "release" / "qqc")
    args = parser.parse_args()
    check(args.qq.resolve(), args.qqc.resolve())
    print("PASS pkg-verify, native linking, pkg-config fallback, and bundled C sources")
