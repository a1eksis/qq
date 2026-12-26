#!/usr/bin/env python3
"""Check bundled C archive linkage and sensitive-input rejection in both compilers."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from seed_fixture import seed_copy
from test_pkg_bundle_mingw import bundle_stage_roots

ROOT = Path(__file__).resolve().parents[1]


def invoke(tool, args, cwd, env):
    return subprocess.run([str(tool), *args], cwd=cwd, env=env, text=True,
                          capture_output=True, timeout=60)


def coff_archive_members(path):
    data = path.read_bytes()
    assert data.startswith(b"!<arch>\n"), path
    members = []
    offset = 8
    while offset + 60 <= len(data):
        header = data[offset:offset + 60]
        name = header[:16].decode("ascii", errors="replace").strip().rstrip("/")
        size = int(header[48:58].decode("ascii").strip())
        body_start = offset + 60
        body = data[body_start:body_start + size]
        if len(body) >= 20 and int.from_bytes(body[:2], "little") in (0x14C, 0x8664, 0xAA64):
            members.append((name, int.from_bytes(body[4:8], "little")))
        offset = body_start + size + (size & 1)
    return members


def settings(root):
    return dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"),
                QQ_STD=str(ROOT / "std"))


def staticlib_bundle(qq, qqc):
    cc = shutil.which("cc") or shutil.which("clang")
    assert cc, "a C compiler is required for the C-ABI library consumer"
    for tool, name in ((qq, "selfhost"), (None, "stage0")):
        with tempfile.TemporaryDirectory(prefix=f"qq-link-bundle-{name}-") as tmp:
            test_root = Path(tmp)
            tool = seed_copy(test_root, qqc, forward_to=qq) if tool is None else tool
            root = test_root / "package"
            root.mkdir()
            (root / "src").mkdir()
            (root / "qq.toml").write_text(
                'name = "static-bundle"\nversion = "0.1.0"\n'
                '[link]\nc_sources = ["left.c", "right.c"]\n'
            )
            (root / "left.c").write_text("int left_value(void) { return 19; }\n")
            (root / "right.c").write_text("int right_value(void) { return 23; }\n")
            (root / "src/lib.qq").write_text(
                'extern "left_value" left() int uses io\n'
                'extern "right_value" right() int uses io\n'
                'bundle_total() int uses io mem: left() + right()\n'
            )
            env = settings(root)
            consumer, binary = root / "consumer.c", root / "consumer"
            targets = [("staticlib", "lib-qq-static.a", [])]
            if sys.platform != "win32":
                targets.append(("so", "lib-qq-shared.so", [f"-Wl,-rpath,{root}"]))
            for target, output_name, flags in targets:
                library = root / output_name
                result = invoke(
                    tool, ["build", "-t", target, "--emit-header", "-o", str(library), "src/lib.qq"],
                    root, env,
                )
                assert result.returncode == 0, (name, target, result.stdout, result.stderr)
                header = library.with_suffix(".h")
                assert library.is_file() and header.is_file()
                if sys.platform == "win32" and target == "staticlib":
                    members = coff_archive_members(library)
                    assert members and any("qq_bundle_0.o" in member for member, _ in members), members
                    assert all(timestamp == 0 for _, timestamp in members), members
                consumer.write_text(
                    f'#include "{header.name}"\nint main(void) {{ return bundle_total() == 42 ? 0 : 1; }}\n'
                )
                built = subprocess.run(
                    [cc, "-std=c11", str(consumer), str(library), *flags, "-lm", "-o", str(binary)],
                    cwd=root, text=True, capture_output=True, timeout=60,
                )
                assert built.returncode == 0, (name, target, built.stdout, built.stderr)
                executed = subprocess.run([str(binary)], cwd=root, capture_output=True, timeout=30)
                assert executed.returncode == 0, (name, target, executed.returncode, executed.stderr)

def save_temps_scope(qq, qqc):
    clang = shutil.which("clang")
    assert clang, "clang is required to inspect compiler arguments"
    with tempfile.TemporaryDirectory(prefix="qq-link-save-temp-scope-") as tmp:
        harness = Path(tmp)
        for initial_tool, name in ((qq, "selfhost"), (None, "stage0")):
            test_root = harness / name
            test_root.mkdir()
            tool = initial_tool or seed_copy(test_root, qqc, forward_to=qq)
            root = test_root / "package"
            (root / "src").mkdir(parents=True)
            (root / ".env-cache").mkdir()
            (root / ".env-cache/marker").write_text("private marker\n")
            temp_dir = root / "tmp=stage"
            temp_dir.mkdir()
            manifest = root / "qq.toml"
            manifest.write_text('name = "save-temp-scope"\nversion = "0.1.0"\n')
            source = root / "src/main.qq"
            source.write_text("main() int: 0\n")
            fake_bin = test_root / "bin"
            fake_bin.mkdir()
            log = test_root / "clang-args.log"
            env_log = test_root / "clang-env.log"
            stage_modes = test_root / "stage-modes.log"
            wrapper = fake_bin / "clang"
            wrapper.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "__QQ_CALL__" >> "{log}"\n'
                f'printf "%s\\n" "$@" >> "{log}"\nexec "{clang}" "$@"\n'
            )
            if os.name == "posix":
                wrapper.write_text(
                    f'#!/bin/sh\nprintf "%s\\n" "__QQ_CALL__" >> "{log}"\n'
                    f'printf "%s\\n" "$@" >> "{log}"\n'
                    f'printf "__QQ_ENV__%s|%s|%s\\n" "${{TMPDIR-}}" "${{TMP-}}" "${{TEMP-}}" >> "{env_log}"\n'
                    'for arg in "$@"; do last="$arg"; done\n'
                    'case "$last" in *.o) dir=$(dirname "$last"); '
                    f'mode=$(stat -c %a "$dir" 2>/dev/null || stat -f %Lp "$dir"); '
                    f'parent=$(dirname "$dir"); '
                    f'parent_mode=$(stat -c %a "$parent" 2>/dev/null || stat -f %Lp "$parent"); '
                    f'printf "%s %s\\n" "$mode" "$parent_mode" >> "{stage_modes}" ;; esac\n'
                    f'exec "{clang}" "$@"\n'
                )
            wrapper.chmod(0o755)
            env = settings(test_root)
            env["TMPDIR"] = str(temp_dir)
            env["PATH"] = f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}"
            def compiler_calls():
                if not log.is_file():
                    return []
                return [part.splitlines() for part in log.read_text().split("__QQ_CALL__\n")[1:]]
            plain = root / "plain"
            result = invoke(tool, ["build", "-g", "-t", "native", "-o", str(plain), "src/main.qq"], root, env)
            assert result.returncode == 0, (name, result.stdout, result.stderr)
            plain_calls = compiler_calls()
            assert plain_calls and all("-save-temps=obj" not in call for call in plain_calls), plain_calls
            assert not list(temp_dir.iterdir()), list(temp_dir.iterdir())
            manifest.write_text(
                'name = "save-temp-scope"\nversion = "0.1.0"\n'
                '[link]\nc_sources = ["bridge.c"]\n'
            )
            (root / "bridge.c").write_text("int bridge_value(void) { return 5; }\n")
            source.write_text(
                'extern "bridge_value" bridge_value() i32 uses io\n'
                'main() int uses io mem: if bridge_value() == 5: 0 else: 1\n'
            )
            log.unlink()
            env_log.unlink(missing_ok=True)
            bundled = root / "bundled"
            result = invoke(tool, ["build", "-g", "-t", "native", "-o", str(bundled), "src/main.qq"], root, env)
            assert result.returncode == 0, (name, result.stdout, result.stderr)
            bundle_calls = compiler_calls()
            prefix_maps = [
                arg for call in bundle_calls for arg in call
                if arg.startswith(("-ffile-prefix-map=", "-fdebug-prefix-map="))
            ]
            assert prefix_maps and all(str(temp_dir) not in arg for arg in prefix_maps), prefix_maps
            assert all("-save-temps=obj" not in call for call in bundle_calls), bundle_calls
            if os.name == "posix":
                modes = stage_modes.read_text().splitlines()
                assert modes and all(mode.split() == ["700", "700"] for mode in modes), modes
            object_calls = [call for call in bundle_calls if "-c" in call and "-o" in call]
            assert object_calls, bundle_calls
            stage_roots = bundle_stage_roots(bundle_calls)
            assert len(stage_roots) == len(object_calls), (stage_roots, object_calls)
            assert all(not (path / ".env-cache").exists() for path in stage_roots), stage_roots
            assert all(not path.exists() for path in stage_roots), stage_roots
            if os.name == "posix":
                child_envs = [line.removeprefix("__QQ_ENV__").split("|") for line in env_log.read_text().splitlines()]
                assert len(child_envs) == len(bundle_calls) and all(
                    values == [str(Path(call[call.index("-o") + 1]).resolve().parent)] * 3
                    for call, values in zip(bundle_calls, child_envs)
                ), (bundle_calls, child_envs)
            if os.name == "posix":
                standard_temps = {
                    Path(path).resolve() for path in ("/tmp", "/var/tmp") if Path(path).is_dir()
                }
                for call in object_calls:
                    obj = Path(call[call.index("-o") + 1]).resolve()
                    stage_root = obj.parent.parent
                    assert stage_root.parent in standard_temps, (name, obj, standard_temps)
            assert all("-fdebug-compilation-dir=." in call for call in object_calls), object_calls
            assert all(
                not Path(call[call.index("-c") + 1]).resolve().is_relative_to(root.resolve())
                for call in object_calls
            ), object_calls
            assert not list(temp_dir.iterdir()), list(temp_dir.iterdir())
            executed = subprocess.run([str(bundled)], cwd=root, env=env, capture_output=True, timeout=30)
            assert executed.returncode == 0, (name, executed.returncode, executed.stderr)
            external_temp = test_root / "external-temp"
            external_temp.mkdir()
            external_env = dict(env, TMPDIR=str(external_temp), TMP=str(external_temp), TEMP=str(external_temp))
            safe_output = root / "bundled-safe-temp"
            log.unlink()
            result = invoke(tool, ["build", "-g", "-t", "native", "-o", str(safe_output), "src/main.qq"], root, external_env)
            safe_calls = compiler_calls()
            safe_roots = bundle_stage_roots(safe_calls)
            assert result.returncode == 0 and safe_roots, (name, result.stdout, result.stderr, safe_calls)
            assert not list(external_temp.iterdir()) and all(not path.exists() for path in safe_roots), (name, safe_roots)
            (root / "bridge.c").write_text("int bridge_value( { }\n")
            log.unlink()
            failed = invoke(tool, ["build", "-g", "-t", "native", "-o", str(root / "failed"), "src/main.qq"], root, external_env)
            failed_calls = compiler_calls()
            failed_roots = bundle_stage_roots(failed_calls)
            assert failed.returncode != 0 and failed_roots, (name, failed.stdout, failed.stderr, failed_calls)
            assert not list(external_temp.iterdir()) and all(not path.exists() for path in failed_roots), (name, failed_roots)
            (root / "bridge.c").write_text("int bridge_value(void) { return 5; }\n")
            relative_temp = root / "-relative-temp"
            relative_temp.mkdir()
            relative_env = dict(env, TMPDIR="-relative-temp")
            log.unlink()
            stage_modes.unlink(missing_ok=True)
            relative_output = root / "bundled-relative-temp"
            result = invoke(tool, ["build", "-g", "-t", "native", "-o", str(relative_output), "src/main.qq"], root, relative_env)
            assert result.returncode == 0, (name, result.stdout, result.stderr)
            relative_calls = compiler_calls()
            assert any("-save-temps=obj" in call for call in relative_calls) == (name == "selfhost" and os.name == "nt"), relative_calls
            assert not list(relative_temp.iterdir()), list(relative_temp.iterdir())
            executed = subprocess.run([str(relative_output)], cwd=root, env=relative_env, capture_output=True, timeout=30)
            assert executed.returncode == 0, (name, executed.returncode, executed.stderr)

def env_bundle_rejection(qq, qqc):
    with tempfile.TemporaryDirectory(prefix="qq-link-env-reject-") as tmp:
        root = Path(tmp)
        (root / "src/nested").mkdir(parents=True)
        (root / "qq.toml").write_text(
            'name = "env-bundle"\nversion = "0.1.0"\n'
            '[link]\nc_sources = ["src/bridge.c"]\n'
        )
        (root / "src/bridge.c").write_text("int bridge_value(void) { return 7; }\n")
        (root / ".env-cache").mkdir()
        (root / ".env-cache/marker").write_text("private marker\n")
        (root / "src/main.qq").write_text(
            'extern "bridge_value" bridge_value() i32 uses io\n'
            'main() int uses io mem: if bridge_value() == 7: 0 else: 1\n'
        )
        env = settings(root)
        verified = invoke(qq, ["pkg-verify", "--json"], root, env)
        assert verified.returncode == 0 and json.loads(verified.stdout) == {"ok": True, "n": 0}, verified
        for tool, name in ((qq, "qq"), (qqc, "qqc")):
            output = root / f"env-bundle-{name}"
            built = invoke(tool, ["build", "-t", "native", "-o", str(output), "src/main.qq"], root, env)
            message = built.stdout + built.stderr
            assert built.returncode == 0, (name, message)
            executed = subprocess.run([str(output)], cwd=root, env=env, capture_output=True, timeout=30)
            assert executed.returncode == 0, (name, executed.returncode, executed.stderr)
        shutil.rmtree(root / ".env-cache")
        secret = root / "outside"
        secret.write_text("private marker\n")
        try:
            (root / ".env-canary").symlink_to(secret)
        except (NotImplementedError, OSError):
            pass
        else:
            verify_link = invoke(qq, ["pkg-verify", "--json"], root, env)
            assert verify_link.returncode == 1 and "symlink:" in verify_link.stdout + verify_link.stderr, verify_link
            for tool, name in ((qq, "qq"), (qqc, "qqc")):
                output = root / f"symlink-env-bundle-{name}"
                failed = invoke(tool, ["build", "-t", "native", "-o", str(output), "src/main.qq"], root, env)
                assert failed.returncode == 1 and "symlink:" in failed.stderr, (name, failed.stderr)
                assert not output.exists()
            (root / ".env-canary").unlink()
        (root / "src/nested/.ENV").write_text("private marker\n")
        rejected = invoke(qq, ["pkg-verify", "--json"], root, env)
        assert rejected.returncode == 1 and json.loads(rejected.stdout) == {
            "ok": False, "err": "link_sensitive_input"
        }, rejected
        for tool, name in ((qq, "qq"), (qqc, "qqc")):
            output = root / f"nested-env-bundle-{name}"
            failed = invoke(tool, ["build", "-t", "native", "-o", str(output), "src/main.qq"], root, env)
            assert failed.returncode == 1 and "link_sensitive_input" in failed.stderr, failed
            assert not output.exists()

def dev_bundle_verify(qq):
    with tempfile.TemporaryDirectory(prefix="qq-link-dev-bundle-") as tmp:
        root = Path(tmp)
        app = root / "app"
        dev = root / "dev"
        (app / "src").mkdir(parents=True)
        (dev / "src").mkdir(parents=True)
        (app / "qq.toml").write_text(
            'name = "dev-app"\nversion = "0.1.0"\nentry = "src/main.qq"\n'
            '[dev-deps]\ndev = { path = "../dev" }\n'
            '[allow-unsafe]\ndev = ["extern"]\n'
        )
        (app / "src/main.qq").write_text("main() int: 0\n")
        (dev / "qq.toml").write_text(
            'name = "dev"\nversion = "0.1.0"\n'
            '[link]\nc_sources = ["src/missing.c"]\n'
        )
        (dev / "src/lib.qq").write_text("value() int: 1\n")
        (dev / "src/missing.c").write_text("int dev_bundle(void) { return 1; }\n")
        (dev / "src/.ENV-canary").write_text("private marker\n")
        env = settings(root)
        synced = invoke(qq, ["sync", "--json"], app, env)
        assert synced.returncode == 0, (synced.stdout, synced.stderr)
        verified = invoke(qq, ["pkg-verify", "--json"], app, env)
        assert verified.returncode == 1 and json.loads(verified.stdout) == {
            "ok": False, "err": "link_sensitive_input"
        }, verified


def invalid_bundle_path_rejection(qq, qqc):
    with tempfile.TemporaryDirectory(prefix="qq-link-path-reject-") as tmp:
        root = Path(tmp)
        (root / "src").mkdir()
        (root / "include").mkdir()
        (root / "qq.toml").write_text(
            'name = "bad-link-path"\nversion = "0.1.0"\n'
            '[link]\ninclude_dirs = ["include/"]\n'
        )
        (root / "src/main.qq").write_text("main() int: 0\n")
        env = settings(root)
        for tool, name in ((qq, "qq"), (qqc, "qqc")):
            output = root / f"bad-link-path-{name}"
            failed = invoke(tool, ["build", "-t", "native", "-o", str(output), "src/main.qq"], root, env)
            message = failed.stdout + failed.stderr
            assert failed.returncode == 1 and "link_bad_include_dirs:include/" in message, (
                name, message
            )
            assert not output.exists(), (name, output)


def registry_bundle(qq, qqc):
    with tempfile.TemporaryDirectory(prefix="qq-registry-bundle-") as tmp:
        root = Path(tmp)
        registry = root / "registry"
        package = registry / "pkgs/db-1.0.0"
        extra = registry / "pkgs/extra-1.0.0"
        app = root / "app"
        (registry / "index").mkdir(parents=True)
        (package / "src").mkdir(parents=True)
        (package / "include").mkdir()
        (extra / "src").mkdir(parents=True)
        (extra / "include").mkdir()
        (app / "src").mkdir(parents=True)
        (package / "qq.toml").write_text(
            'name = "db"\nversion = "1.0.0"\nsrc = "src"\n'
            '[link]\nc_sources = ["src/db.c"]\ninclude_dirs = ["include"]\n'
        )
        (package / "src/lib.qq").write_text("value() int: 7\n")
        source = package / "src/db.c"
        source.write_text(
            '#include "config.h"\n#include <stdlib.h>\n#include <string.h>\n'
            'int db_value(void) { return PKG_VALUE; }\n'
            'int db_source_path_clean(void) { const char *expected = getenv("QQ_EXPECT_SOURCE"); '
            'return expected && strcmp(__FILE__, expected) == 0; }\n'
        )
        (package / "include/config.h").write_text("#define PKG_VALUE 7\n")
        (extra / "qq.toml").write_text(
            'name = "extra"\nversion = "1.0.0"\nsrc = "src"\n'
            '[link]\nc_sources = ["src/extra.c"]\ninclude_dirs = ["include"]\n'
        )
        (extra / "src/lib.qq").write_text("value() int: 13\n")
        (extra / "src/extra.c").write_text(
            '#include "config.h"\nint extra_value(void) { return PKG_VALUE; }\n'
        )
        (extra / "include/config.h").write_text("#define PKG_VALUE 13\n")
        (registry / "index/db.toml").write_text(
            '[[version]]\nnum = "1.0.0"\nsource = "dir:pkgs/db-1.0.0"\n'
        )
        (registry / "index/extra.toml").write_text(
            '[[version]]\nnum = "1.0.0"\nsource = "dir:pkgs/extra-1.0.0"\n'
        )
        (app / "qq.toml").write_text(
            'name = "app"\nversion = "0.1.0"\nentry = "src/main.qq"\n'
            '[deps]\ndb = "1.0.0"\nextra = "1.0.0"\n'
            '[allow-unsafe]\ndb = ["extern"]\nextra = ["extern"]\n'
        )
        (app / "src/main.qq").write_text(
            'extern "db_value" db_value() i32 uses io\n'
            'extern "db_source_path_clean" db_source_path_clean() i32 uses io\n'
            'extern "extra_value" extra_value() i32 uses io\n'
            'main() int uses io mem:\n if db_value() != 7 || extra_value() != 13 || db_source_path_clean() != 1: return 1\n 0\n'
        )
        cache = root / "cache"
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(cache),
                   QQ_STD=str(ROOT / "std"), QQ_REGISTRY=registry.as_uri(), QQ_EXPECT_SOURCE="src/db.c")
        synced = invoke(qq, ["sync", "--json"], app, env)
        assert synced.returncode == 0 and json.loads(synced.stdout)["n"] == 2, synced
        lock = (app / "qq.lock").read_text()
        match = re.search(r'(?ms)^\[\[pkg\]\]\nname = "db".*?^sha256 = "([0-9a-f]{64})"$', lock)
        assert match, lock
        cached = cache / "sha256" / match.group(1)
        pinned_source = cached / "src/db.c"
        original = pinned_source.read_bytes()
        pinned_source.write_text("int db_value(void) { return 9; }\n")
        drift = invoke(qq, ["pkg-verify", "--json"], app, env)
        assert drift.returncode == 1 and "sha_mismatch" in drift.stdout, drift
        pinned_source.write_bytes(original)
        verified = invoke(qq, ["pkg-verify", "--json"], app, env)
        assert verified.returncode == 0 and json.loads(verified.stdout) == {"ok": True, "n": 2}, verified
        relative_tmp = app / "-bundle-tmp"
        equals_tmp = app / "bundle=temp"
        relative_tmp.mkdir()
        equals_tmp.mkdir()
        temp_cases = [("relative", "-bundle-tmp"), ("equals", str(equals_tmp))]
        for tool, name in ((qq, "qq"), (qqc, "qqc")):
            for temp_name, temp_path in temp_cases:
                build_env = dict(env, TMPDIR=temp_path)
                output = app / f"linked-{name}-{temp_name}"
                built = invoke(tool, ["build", "-t", "native", "-o", str(output), "src/main.qq"], app, build_env)
                assert built.returncode == 0, (name, temp_name, built.stdout, built.stderr)
                data = output.read_bytes()
                assert b"src/db.c" in data, f"{name} did not preserve a stable __FILE__ value"
                assert b"qq_bundle" not in data and b"qq-bundle-" not in data, "staged path leaked through __FILE__"
                executed = subprocess.run([str(output)], cwd=app, env=build_env, capture_output=True, timeout=30)
                assert executed.returncode == 0, (name, temp_name, executed.returncode, executed.stderr)

        reader = shutil.which("readelf") or shutil.which("llvm-readelf")
        if reader:
            for tool, name in ((qq, "qq"), (qqc, "qqc")):
                debug = app / f"debug-bundle-{name}"
                built = invoke(tool, ["build", "-g", "-t", "native", "-o", str(debug), "src/main.qq"], app, env)
                assert built.returncode == 0, (name, built.stdout, built.stderr)
                lines = subprocess.run([reader, "--debug-dump=decodedline", str(debug)],
                                       text=True, capture_output=True, timeout=30)
                assert lines.returncode == 0 and "db.c" in lines.stdout, (name, lines.stderr)
                assert "qq_bundle" not in lines.stdout and "qq-bundle" not in lines.stdout, lines.stdout
        vendored = invoke(qq, ["vendor", "--json"], app, env)
        assert vendored.returncode == 0 and json.loads(vendored.stdout) == {"ok": True, "n": 2}, vendored
        shutil.rmtree(cache)
        shutil.rmtree(registry)
        offline = dict(env)
        offline.pop("QQ_REGISTRY", None)
        for tool in qq, qqc:
            output = app / f"offline-{Path(tool).name}"
            built = invoke(tool, ["build", "-t", "native", "-o", str(output), "src/main.qq"], app, offline)
            assert built.returncode == 0, (tool, built.stdout, built.stderr)
            executed = subprocess.run([str(output)], cwd=app, env=offline, capture_output=True, timeout=30)
            assert executed.returncode == 0, (tool, executed.returncode, executed.stderr)
        vendored_source = app / "vendor/db/src/db.c"
        assert vendored_source.is_file(), vendored_source
        vendored_source.write_text("int db_value(void) { return 10; }\n")
        for tool in qq, qqc:
            output = app / f"drift-{Path(tool).name}"
            failed = invoke(tool, ["build", "-t", "native", "-o", str(output), "src/main.qq"], app, offline)
            assert failed.returncode == 1 and any(
                reason in failed.stderr for reason in ("vendor_drift:db", "sha_mismatch")
            ), failed.stderr
            assert not output.exists()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--case", choices=("all", "staticlib", "temps", "env", "paths", "dev", "registry"), default="all")
    args = parser.parse_args()
    qq, qqc = args.qq.resolve(), args.qqc.resolve()
    if args.case == "all":
        check(qq, qqc)
        print("PASS bundled C source staging, native linkage, and input checks")
    elif args.case == "staticlib":
        staticlib_bundle(qq, qqc)
        print("PASS bundled C sources link into static and shared libraries with qq and qqc")
    elif args.case == "temps":
        save_temps_scope(qq, qqc)
        print("PASS qq and qqc keep bundle sources outside package-root TMPDIR")
    elif args.case == "env":
        env_bundle_rejection(qq, qqc)
        print("PASS nested .ENV is rejected by qq and qqc before C compilation")
    elif args.case == "dev":
        dev_bundle_verify(qq)
        print("PASS pkg-verify checks dev-only bundle inputs without compiling C")
    elif args.case == "paths":
        invalid_bundle_path_rejection(qq, qqc)
        print("PASS trailing-slash include paths are rejected by qq and qqc")
    elif args.case == "registry":
        registry_bundle(qq, qqc)
        print("PASS registry bundle pinning and offline vendor replay")


def check(qq, qqc):
    staticlib_bundle(qq, qqc)
    save_temps_scope(qq, qqc)
    from test_pkg_bundle_mingw import check as check_mingw
    check_mingw(qq, qqc)
    env_bundle_rejection(qq, qqc)
    dev_bundle_verify(qq)
    invalid_bundle_path_rejection(qq, qqc)
    registry_bundle(qq, qqc)


if __name__ == "__main__":
    main()
