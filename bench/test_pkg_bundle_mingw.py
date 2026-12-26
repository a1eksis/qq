#!/usr/bin/env python3
"""Check MinGW debug flags for bundled and generated C compilation."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from seed_fixture import seed_copy

ROOT = Path(__file__).resolve().parents[1]


def bundle_stage_roots(calls):
    return [Path(call[call.index("-o") + 1]).resolve().parent.parent
            for call in calls if "-c" in call and "-o" in call]


def check_graph_root_stage_isolation(qq: Path, qqc: Path) -> None:
    clang = shutil.which("clang")
    assert clang, "clang is required to observe bundle staging paths"
    for initial_tool, name in ((qq, "selfhost"), (None, "stage0")):
        with tempfile.TemporaryDirectory(prefix=f"qq-link-graph-stage-{name}-") as tmp:
            root = Path(tmp)
            app, db, extra = root / "app", root / "db", root / "extra"
            for package in (app, db, extra):
                (package / "src").mkdir(parents=True)
            (db / "qq.toml").write_text(
                'name = "db"\nversion = "1.0.0"\n[link]\nc_sources = ["db.c"]\n'
            )
            (db / "db.c").write_text("int db_value(void) { return 3; }\n")
            (db / ".env-canary").write_text("private marker\n")
            (db / "src/lib.qq").write_text("value() int: 3\n")
            (extra / "qq.toml").write_text(
                'name = "extra"\nversion = "1.0.0"\n[link]\nc_sources = ["extra.c"]\n'
            )
            (extra / "extra.c").write_text("int extra_value(void) { return 4; }\n")
            (extra / ".env-canary").write_text("private marker\n")
            (extra / "src/lib.qq").write_text("value() int: 4\n")
            manifest = app / "qq.toml"
            manifest.write_text(
                'name = "app"\nversion = "0.1.0"\nentry = "src/main.qq"\n'
                '[deps]\ndb = { path = "../db" }\nextra = { path = "../extra" }\n'
                '[allow-unsafe]\ndb = ["extern"]\nextra = ["extern"]\n'
            )
            valid_manifest = manifest.read_text()
            (app / "src/main.qq").write_text(
                'extern "db_value" db_value() i32 uses io\n'
                'extern "extra_value" extra_value() i32 uses io\n'
                'main() i32 uses io mem: if db_value()+extra_value()==7: 0 else: 1\n'
            )
            tool = initial_tool or seed_copy(root, qqc, forward_to=qq)
            env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"),
                       QQ_STD=str(ROOT / "std"))
            sync = subprocess.run([str(qq), "sync", "--json"], cwd=app, env=env,
                                  text=True, capture_output=True, timeout=60)
            assert sync.returncode == 0, (name, sync.stdout, sync.stderr)
            for bad in ("CONIN$.c", "src/CONOUT$.c", "src/CLOCK$.c", "src/COM¹.c", "src/LPT².c"):
                manifest.write_text(valid_manifest + f'\n[link]\nc_sources = ["{bad}"]\n')
                rejected = subprocess.run(
                    [str(tool), "build", "-t", "native", "-o", str(app / "bad"), "src/main.qq"],
                    cwd=app, env=env, text=True, capture_output=True, timeout=30,
                )
                assert rejected.returncode == 1 and f"link_bad_c_sources:{bad}" in rejected.stdout + rejected.stderr, (
                    name, bad, rejected.stdout, rejected.stderr
                )
            manifest.write_text(valid_manifest)
            temp = extra / "compiler-temp"
            temp.mkdir()
            fake_bin, log, leak = root / "bin", root / "clang.log", root / "env-leak.log"
            fake_bin.mkdir()
            wrapper = fake_bin / "clang"
            wrapper.write_text(
                f'#!/bin/sh\nprintf "__QQ_CALL__\\n" >> "{log}"\n'
                f'printf "%s\\n" "$@" >> "{log}"\n'
                'for arg in "$@"; do case "$arg" in */db.c|*/extra.c) '
                f'if find "$(dirname "$arg")" -maxdepth 1 -name ".env*" -print -quit | grep -q .; '
                f'then printf leak >> "{leak}"; fi ;; esac; done\n'
                f'exec "{clang}" "$@"\n'
            )
            wrapper.chmod(0o755)
            env.update(TMPDIR=str(temp), TMP=str(temp), TEMP=str(temp),
                       PATH=f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}")
            output = app / "linked"
            built = subprocess.run([str(tool), "build", "-t", "native", "-o", str(output),
                                    "src/main.qq"], cwd=app, env=env, text=True,
                                   capture_output=True, timeout=60)
            calls = [part.splitlines() for part in log.read_text().split("__QQ_CALL__\n")[1:]]
            bundle_calls = [call for call in calls if "-c" in call and "-o" in call
                            and Path(call[call.index("-c") + 1]).name in {"db.c", "extra.c"}]
            stages = bundle_stage_roots(bundle_calls)
            roots = [path.resolve() for path in (app, db, extra)]
            assert built.returncode == 0 and len(stages) == 2, (name, built, bundle_calls)
            assert all(not stage.is_relative_to(package) for stage in stages for package in roots), stages
            assert all(not stage.exists() for stage in stages) and not list(temp.iterdir()), stages
            assert not leak.exists(), "root .env files reached the bundle staging directory"
            ran = subprocess.run([str(output)], cwd=app, env=env, capture_output=True, timeout=30)
            assert ran.returncode == 0, (name, ran.returncode, ran.stderr)


def non_link_outputs(qq: Path, qqc: Path) -> None:
    cc = shutil.which("cc") or shutil.which("clang")
    assert cc, "a C compiler is required for the archive consumer"
    with tempfile.TemporaryDirectory(prefix="qq-bundle-non-link-") as tmp:
        root = Path(tmp)
        package, tools, trace = root / "package", root / "tools", root / "pkg-config.log"
        package.mkdir()
        tools.mkdir()
        probe = tools / "pkg-config"
        probe.write_text('#!/bin/sh\nprintf "%s\\n" "$*" > "$QQ_PKG_CONFIG_TRACE"\nexit 7\n')
        probe.chmod(0o755)
        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"),
                   QQ_STD=str(ROOT / "std"), QQ_PKG_CONFIG_TRACE=str(trace),
                   PATH=f"{tools}{os.pathsep}{os.environ.get('PATH', '')}")
        spec = ('name = "bundle-non-link"\nversion = "0.1.0"\n[link]\n'
                'c_sources = ["bridge.c"]\npkg_config = ["bundle-probe"]\n')
        manifest = package / "qq.toml"
        (package / "bridge.c").write_text("int bridge_value(void) { return 42; }\n")
        (package / "lib.qq").write_text('extern "bridge_value" bridge_value() i32 uses io\n'
                                       'answer() i32 uses io mem: bridge_value()\n')

        def build(tool, target, out, *flags):
            return subprocess.run([str(tool), "build", "-t", target, *flags, "-o", out.name,
                                   "lib.qq"], cwd=package, env=env, text=True,
                                  capture_output=True, timeout=60)

        for tool, name in ((qq, "selfhost"), (seed_copy(root, qqc, forward_to=qq), "stage0")):
            manifest.write_text(spec)
            emitted = package / f"{name}.c"
            p = build(tool, "dll", emitted, "--emit-header", "--emit-def")
            assert p.returncode == 0 and not trace.exists(), (name, p)
            assert all(emitted.with_suffix(ext).is_file() for ext in (".c", ".h", ".def")), name
            archive, consumer = package / f"lib-{name}.a", package / "consumer.c"
            p = build(tool, "staticlib", archive, "--emit-header")
            assert p.returncode == 0 and archive.is_file() and not trace.exists(), (name, p)
            consumer.write_text(f'#include "{archive.with_suffix(".h").name}"\n'
                                'int main(void) { return answer() == 42 ? 0 : 1; }\n')
            exe = package / "consumer"
            p = subprocess.run([cc, str(consumer), str(archive), "-lm", "-o", str(exe)],
                               text=True, capture_output=True, timeout=60)
            assert p.returncode == 0, (name, p)
            assert subprocess.run([str(exe)], timeout=30).returncode == 0, name

            dll = package / f"{name}.dll"
            p = build(tool, "dll", dll)
            assert p.returncode == 1 and "link_pkg_config_failed:bundle-probe" in p.stderr, (name, p)
            assert not dll.exists() and trace.read_text() == "--libs bundle-probe\n", name
            trace.unlink()
            manifest.write_text(spec.replace('"bridge.c"', '"../bridge.c"'))
            rejected = package / f"{name}-bad.c"
            p = build(tool, "dll", rejected)
            assert p.returncode == 1 and "link_bad_c_sources:../bridge.c" in p.stderr, (name, p)
            assert not rejected.exists() and not trace.exists(), name


def check(qq: Path, qqc: Path) -> None:
    if os.name == "nt":
        return
    non_link_outputs(qq, qqc)
    for initial_tool, name in ((qq, "selfhost"), (None, "stage0")):
        with tempfile.TemporaryDirectory(prefix=f"qq-mingw-debug-{name}-") as tmp:
            root = Path(tmp)
            fake_bin, log = root / "fake-bin", root / "args.log"
            temp_base = root / "compiler-temp"
            fake_bin.mkdir()
            temp_base.mkdir()
            wrapper = fake_bin / "x86_64-w64-mingw32-gcc"
            wrapper.write_text(
                f'#!/bin/sh\nprintf "__QQ_CALL__\\n" >> "{log}"\nprintf "%s\\n" "$@" >> "{log}"\n'
                'out=\nprev=\nfor arg in "$@"; do\n'
                ' if [ "$prev" = "-o" ]; then out="$arg"; break; fi\n'
                ' prev="$arg"\ndone\n'
                'if [ "${out##*.}" = "o" ]; then\n printf x > "$out"\n exit 0\nfi\n'
                'if [ "${QQ_FAKE_GCC_FAIL:-0}" = "1" ]; then exit 73; fi\n'
                'printf x > "$out"\nexit 0\n'
            )
            wrapper.chmod(0o755)
            tool = initial_tool or seed_copy(root, qqc, forward_to=qq)
            package = root / "package"
            (package / "src").mkdir(parents=True)
            (package / "qq.toml").write_text(
                'name = "mingw-debug"\nversion = "0.1.0"\n[link]\n'
                'c_sources = ["bridge.c"]\n'
            )
            (package / "bridge.c").write_text("int bridge(void) { return 0; }\n")
            (package / "src/lib.qq").write_text("value() int: 0\n")
            env = dict(
                os.environ,
                QQ_HOME=str(root / "home"),
                QQ_CACHE=str(root / "cache"),
                QQ_STD=str(ROOT / "std"),
                TMPDIR=str(temp_base),
                TMP=str(temp_base),
                TEMP=str(temp_base),
                PATH=f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
            )
            result = subprocess.run(
                [str(tool), "build", "-g", "-t", "dll", "-o", str(package / "out.dll"),
                 "src/lib.qq"],
                cwd=package, env=env, text=True, capture_output=True, timeout=60,
            )
            calls = [part.splitlines() for part in log.read_text().split("__QQ_CALL__\n")[1:]]
            assert result.returncode == 0 and len(calls) == 2, (name, result, calls)
            assert "-c" in calls[0] and "-shared" in calls[1], (name, calls)
            assert all("-fdebug-compilation-dir=." not in call for call in calls), (name, calls)
            assert all(any(arg.startswith("-fdebug-prefix-map=") for arg in call) for call in calls), calls
            stage_roots = bundle_stage_roots(calls)
            assert len(stage_roots) == 1, (name, calls)
            assert (package / "out.dll").is_file() and not list(temp_base.iterdir()), name
            assert all(not path.exists() for path in stage_roots), (name, stage_roots)
            log.unlink()
            env["QQ_FAKE_GCC_FAIL"] = "1"
            failed = subprocess.run(
                [str(tool), "build", "-g", "-t", "dll", "-o", str(package / "out-fail.dll"),
                 "src/lib.qq"],
                cwd=package, env=env, text=True, capture_output=True, timeout=60,
            )
            failure_calls = [part.splitlines() for part in log.read_text().split("__QQ_CALL__\n")[1:]]
            assert failed.returncode != 0 and len(failure_calls) == 2, (name, failed, failure_calls)
            failed_roots = bundle_stage_roots(failure_calls)
            assert len(failed_roots) == 1, (name, failure_calls)
            assert not list(temp_base.iterdir()) and not (package / "out-fail.dll").exists(), name
            assert all(not path.exists() for path in failed_roots), (name, failed_roots)
    check_graph_root_stage_isolation(qq, qqc)
