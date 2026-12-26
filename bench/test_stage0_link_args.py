#!/usr/bin/env python3
"""Check native linker flags and C library output in both compilers."""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from pkg_test_cases import require_cases
from seed_fixture import seed_copy

LINK_CASE = "native test driver receives ordered link flags"


def run(qqc: Path, args: list[str], cwd: Path, env: dict[str, str], code: int = 0):
    p = subprocess.run([str(qqc), *args], cwd=cwd, env=env, text=True, capture_output=True, timeout=60)
    assert p.returncode == code, (args, p.returncode, p.stdout, p.stderr)
    return p


def split_fixture(payload, probe):
    functions = []
    for i in range(24):
        start = f"split_{i - 1}(n)" if i else "n"
        functions.append(f"split_{i}(n int) int:\n p = {start}\n" + " p += 1\n" * 48 + " p\n")
    return (
        probe + "".join(functions) + 'main() int uses io mem:\n'
        ' if probe()!=7 || split_23(0)!=1152: return 1\n'
        f' io.print("{payload}")\n'
        ' 0\n'
    )


def split_compiler_env(tool, root, source, env, extra_args=()):
    out = root / "split-linked-app"
    if os.name != "posix":
        run(tool, ["build", "-t", "native", *extra_args, "-o", str(out), str(source)], root, env)
        return out
    clang = shutil.which("clang")
    assert clang, "clang is required to inspect split compiler calls"
    wrapper_dir = root / "compiler wrapper"
    wrapper_dir.mkdir(exist_ok=True)
    wrapper = wrapper_dir / "clang"
    log = wrapper_dir / "calls.jsonl"
    log.unlink(missing_ok=True)
    caller_temp = wrapper_dir / "caller temp"
    caller_temp.mkdir(exist_ok=True)
    wrapper.write_text(
        "#!/usr/bin/env python3\nimport json, os, sys\n"
        "values = [os.getenv(key) for key in ('TMPDIR', 'TMP', 'TEMP')]\n"
        "with open(os.environ['QQ_COMPILER_LOG'], 'ab', buffering=0) as log:\n"
        "    log.write((json.dumps([sys.argv[1:], values]) + '\\n').encode())\n"
        f"os.execv({clang!r}, [{clang!r}, *sys.argv[1:]])\n"
    )
    wrapper.chmod(0o755)
    probe_env = dict(env, QQ_COMPILER_LOG=str(log), TMPDIR=str(caller_temp), TMP=str(caller_temp),
                     TEMP=str(caller_temp), PATH=f"{wrapper_dir}{os.pathsep}{env.get('PATH', os.defpath)}")
    run(tool, ["build", "-t", "native", *extra_args, "-o", str(out), str(source)], root, probe_env)
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    unit_names = [Path(args[args.index("-c") + 1]).stem for args, _ in calls if "-c" in args]
    links = [args for args, _ in calls if "-c" not in args]
    assert sum(s.startswith("u") and s[1:].isdigit() for s in unit_names) >= 2 and len(links) == 1, (tool, calls)
    for args, values in calls:
        staged = Path(args[args.index("-o") + 1]).resolve().parent
        assert values == [str(staged)] * 3 and staged != caller_temp.resolve(), (tool, args, values)
        assert not staged.exists(), (tool, staged)
    assert not list(caller_temp.iterdir()), caller_temp
    return out


def manifests(qq, qqc, root, source, tests, lib_dir, env):
    # Only the application declares extern functions. Neither dependency is imported.
    app, bridge, leaf = root / "app", root / "bridge", root / "native/leaf"
    for folder in app, bridge, leaf:
        folder.mkdir(parents=True)
    main = app / "main.qq"
    case = app / "link_test.qq"
    shutil.copyfile(source, main)
    shutil.copyfile(tests, case)
    doc = app / "qq.toml"
    doc.write_text(f'[link]\nsearch = ["../{lib_dir.name}"]\nlibs = ["qqprobe"]\n')
    for tool in qq, qqc:
        run(tool, ["run", "-t", "native", str(main)], root, env)

    # The loader skips empty manifests and resolves a source directory
    # through the path the caller gave. Link and safety must use its owner.
    for folder in app / "nested", root / "shared/src":
        folder.mkdir(parents=True)
        shutil.copyfile(source, folder / "main.qq")
    (app / "nested/qq.toml").touch()
    (root / "shared/qq.toml").write_text('[link]\nlibs=["missing"]\n')
    (app / "linked").symlink_to(root / "shared/src", target_is_directory=True)
    for file in ("nested/main.qq", "linked/main.qq"):
        report = json.loads(run(qq, ["safety", "--json", file], app, env).stdout)
        assert report.get("native_link") == [
            {"package": ".", "libs": ["qqprobe"], "pkg_config": [], "search": [f"../{lib_dir.name}"],
             "c_sources": [], "include_dirs": []}
        ], report
        for tool in qq, qqc:
            run(tool, ["run", "-t", "native", file], app, env)

    (app / "alternate.qq").write_text("main() int: 17\n")
    doc.write_text('description = """\nentry = "alternate.qq"\n# end """\n'
                   '"tool=conf".labels = [\n [1,2],\n [3,4]\n]\nentry = """main.qq"""\n'
                   f'[link]\nsearch = ["../{lib_dir.name}"]\nlibs = ["qqprobe"]\n')
    for tool in qq, qqc:
        run(tool, ["run", "-t", "native"], app, env)

    # The description contains sample metadata. Only the actual table below it applies.
    doc.write_text(
        '[package]\nname = "app"\ndescription = """\n[link]\nlibs = ["sample"]\n# end """\n'
        '[link]\nlibs = ["""qq\\\n    probe"""]\n'
        f"search = ['''\n../{lib_dir.name}''']\n"
    )
    report = json.loads(run(qq, ["safety", "--json", str(main)], root, env).stdout)
    assert report["native_link"][0]["libs"] == ["qqprobe"], report
    for tool in qq, qqc:
        run(tool, ["run", "-t", "native", str(main)], root, env)

    # A transitive declaration requires an extern grant from the application.
    for folder in bridge, leaf:
        (folder / "lib.qq").write_text("value() int: 1\n")
    edge = 'name="bridge"\n[deps]\nleaf={path="../native/leaf"}\n[allow-unsafe]\nleaf=["all"]\n'
    (bridge / "qq.toml").write_text(edge)
    shutil.copytree(lib_dir, leaf / "native libs")
    leaf_doc = leaf / "qq.toml"
    config = 'name="leaf"\n[link]\nsearch=["./native libs/"]\npkg_config=["qqprobe"]\n'
    leaf_doc.write_text(config)
    shutil.copytree(leaf, leaf.with_name("other"))
    grant = 'name="app"\n[deps]\nbridge={path="../bridge"}\n[allow-unsafe]\nleaf=["extern"]\n'
    doc.write_text(grant)
    marker = root / "queries"
    probe = root / "pkg-config"
    probe.write_text(
        '#!/bin/sh\n[ "$#" = 2 ] && [ "$1" = --libs ] && [ "$2" = qqprobe ] || exit 1\n'
        'echo "$2" >> "$QQ_PROBE_LOG"\n'
        'printf "%s\\n" "$QQ_PROBE_FLAGS"\n')
    probe.chmod(0o755)
    env = dict(env, PATH=str(root) + os.pathsep + env.get("PATH", os.defpath),
               QQ_PROBE_LOG=str(marker), QQ_PROBE_FLAGS="-lqqprobe")
    for field in ('libs=[":libqqprobe.a"]', 'search=["../shared"]', 'search=["lib/../shared"]',
                  f'search=[{json.dumps(str(lib_dir))}]'):
        leaf_doc.write_text('name="leaf"\n[link]\n' + field + '\n')
        denied = run(qq, ["sync", "--json"], app, env, 1)
        assert json.loads(denied.stdout)["err"].startswith("link_bad_"), denied
        assert not (app / "qq.lock").exists()
    leaf_doc.write_text(config)
    run(qq, ["sync", "--json"], app, env)
    run(qq, ["pkg-verify", "--json"], app, env)
    assert not marker.exists()
    original = (app / "qq.lock").read_bytes()
    out = app / "native-probe"
    build = ["build", "-t", "native", "-o", str(out), str(main)]
    # A live edit must pass the same checks before either compiler queries a tool.
    alias = leaf / "alias"
    alias.symlink_to(lib_dir, target_is_directory=True)
    for path in ("../shared", str(lib_dir), "alias/lib", "lib.qq", "C:/libs"):
        leaf_doc.write_text(config.replace("./native libs/", path))
        report = json.loads(run(qq, ["safety", "--json", str(main)], root, env, 1).stdout)
        assert report.get("link_error") == f"link_bad_search:{path}", report
        for tool in qq, qqc:
            denied = run(tool, build, root, env, 1)
            assert f"link_bad_search:{path}" in denied.stderr and not marker.exists(), denied
    alias.unlink()
    leaf_doc.write_text(config)
    for tool in qq, qqc:
        run(tool, build, root, env)
        run(out, [], root, env)
        assert marker.read_text() == "qqprobe\n"
        marker.unlink()
        # No query, including one from the root, may precede graph validation.
        direct = '[link]\npkg_config=["qqprobe"]\n'
        doc.write_text(grant.replace('"extern"', '"mem"') + direct)
        denied = run(tool, build, root, env, 1)
        assert "link_requires_extern:leaf" in denied.stderr and not marker.exists(), denied
        doc.write_text(grant + direct)
        # A second declaration must replay relative search paths from its
        # own directory even when the tool output came from the first one.
        saved = leaf_doc.read_text()
        leaf_doc.write_text('name="leaf"\n' + direct)
        relative = "-L'native libs' -lqqprobe"
        run(tool, build, root, dict(env, QQ_PROBE_FLAGS=relative))
        run(out, [], root, env)
        assert marker.read_text() == "qqprobe\n"
        marker.unlink()
        leaf_doc.write_text(saved)
        (bridge / "qq.toml").write_text(edge.replace("native/leaf", "native/other"))
        stale = run(tool, build, root, env, 1)
        assert "drift:leaf" in stale.stderr and not marker.exists(), stale
        (bridge / "qq.toml").write_text(edge)
        doc.write_text(grant)
        bad = run(tool, build, root, dict(env, QQ_PROBE_FLAGS="-l:libqqprobe.a"), 1)
        assert "link_pkg_config_bad_lib" in bad.stderr and marker.exists(), bad
        marker.unlink()
        bad = run(tool, build, root, dict(env, QQ_PROBE_FLAGS="-Wl,--whole-archive"), 1)
        assert "link_pkg_config_unsupported:-Wl,--whole-archive" in bad.stderr, bad
        assert marker.read_text() == "qqprobe\n"
        marker.unlink()
        doc.write_text(grant.replace("[deps]", "[dev-deps]"))
        result = run(tool, ["test", "--json", "-t", "native", str(case)], root, env)
        require_cases(result, [case], LINK_CASE)
        assert marker.read_text() == "qqprobe\n"
        marker.unlink()
        doc.write_text(grant)
        assert (app / "qq.lock").read_bytes() == original


def static_archives(qq, qqc, cc, root, env):
    ar = shutil.which("ar") or shutil.which("llvm-ar")
    if not ar:
        print("SKIP static archive ordering requires ar or llvm-ar")
        return
    # The application also declares the leaf directly. Sorting by name or
    # visiting each root first would place its archive before its caller.
    for name, edge, code in (
        ("aleaf", "", "int qq_leaf(void) { return 7; }"),
        ("zparent", '[deps]\naleaf={path="../aleaf"}\n',
         "extern int qq_leaf(void); int qq_ffi_probe(void) { return qq_leaf(); }"),
    ):
        package = root / name
        package.mkdir()
        (package / "qq.toml").write_text(f'name="{name}"\n{edge}[link]\nsearch=["."]\nlibs=["{name}"]\n')
        (package / "probe.c").write_text(code + "\n")
        run(cc, ["-c", "probe.c", "-o", "probe.o"], package, env)
        run(ar, ["rcs", f"lib{name}.a", "probe.o"], package, env)
    (root / "qq.toml").write_text(
        '[deps]\naleaf={path="aleaf"}\nzparent={path="zparent"}\n'
        '[allow-unsafe]\naleaf=["extern"]\nzparent=["extern"]\n')
    run(qq, ["sync", "--json"], root, env)
    for tool in qq, qqc:
        run(tool, ["run", "-t", "native", "main.qq"], root, env)

    repeated = root / "repeated"
    repeated.mkdir()
    for name, code in (
        ("bounce", "extern int middle(void); int p_root(void) { return middle(); }\n"
                   "int tail2(void) { return 7; }"),
        ("bridge", "extern int tail2(void); int middle(void) { return tail2(); }"),
    ):
        (repeated / f"{name}.c").write_text(code + "\n")
        run(cc, ["-c", f"{name}.c", "-o", f"{name}.o"], repeated, env)
        run(ar, ["rcs", f"lib{name}.a", f"{name}.o"], repeated, env)
    (repeated / "qq.toml").write_text(
        '[link]\nsearch=["."]\nlibs=["bounce","bridge","bounce"]\n'
    )
    (repeated / "main.qq").write_text(
        'extern "p_root" root() i32 uses io\n'
        'main() int uses io mem:\n if root()!=7: return 1\n 0\n'
    )
    for tool in qq, qqc:
        run(tool, ["run", "-t", "native", "main.qq"], repeated, env)


def check(qqc: Path, qq: Path) -> None:
    cc = shutil.which("cc") or shutil.which("clang")
    if not cc or sys.platform not in ("linux", "darwin"):
        print("SKIP Stage 0 linker flags require a Unix C compiler")
        return
    with tempfile.TemporaryDirectory(prefix="qq-stage0-link-") as tmp:
        root = Path(tmp)
        lib_dir = root / "native libraries with spaces"
        lib_dir.mkdir()
        c_src = root / "probe.c"
        c_src.write_text("int qq_ffi_probe(void) { return 7; }\n")
        lib = lib_dir / ("libqqprobe.dylib" if sys.platform == "darwin" else "libqqprobe.so")
        shared = ["-dynamiclib"] if sys.platform == "darwin" else ["-shared", "-fPIC"]
        run_cc = subprocess.run([cc, *shared, str(c_src), "-o", str(lib)], capture_output=True, text=True, timeout=60)
        assert run_cc.returncode == 0, (run_cc.returncode, run_cc.stderr)

        env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"))
        paired_qqc = seed_copy(root, qqc, forward_to=qq)
        library_tools = (qq, paired_qqc)
        integer_macros = (
            "INT8_MIN", "INT8_MAX", "UINT8_MAX", "INT16_MIN", "INT16_MAX", "UINT16_MAX",
            "INT32_MIN", "INT32_MAX", "UINT32_MAX", "INT64_MIN", "INT64_MAX", "UINT64_MAX",
            "INT_LEAST8_MIN", "INT_LEAST8_MAX", "UINT_LEAST8_MAX", "INT_LEAST16_MIN", "INT_LEAST16_MAX", "UINT_LEAST16_MAX",
            "INT_LEAST32_MIN", "INT_LEAST32_MAX", "UINT_LEAST32_MAX", "INT_LEAST64_MIN", "INT_LEAST64_MAX", "UINT_LEAST64_MAX",
            "INT_FAST8_MIN", "INT_FAST8_MAX", "UINT_FAST8_MAX", "INT_FAST16_MIN", "INT_FAST16_MAX", "UINT_FAST16_MAX",
            "INT_FAST32_MIN", "INT_FAST32_MAX", "UINT_FAST32_MAX", "INT_FAST64_MIN", "INT_FAST64_MAX", "UINT_FAST64_MAX",
            "INTPTR_MIN", "INTPTR_MAX", "UINTPTR_MAX", "INTMAX_MIN", "INTMAX_MAX", "UINTMAX_MAX",
            "PTRDIFF_MIN", "PTRDIFF_MAX", "SIZE_MAX", "SIG_ATOMIC_MIN", "SIG_ATOMIC_MAX", "WCHAR_MIN", "WCHAR_MAX", "WINT_MIN", "WINT_MAX",
            "INT8_C", "UINT8_C", "INT16_C", "UINT16_C", "INT32_C", "UINT32_C", "INT64_C", "UINT64_C", "INTMAX_C", "UINTMAX_C",
        )
        macro_source = root / "integer_macro.qq"
        macro_source.write_text("".join(f"{name}() uint: {i}\n" for i, name in enumerate(integer_macros)) + "valid(value uint) uint: value\n")
        for tool in library_tools:
            macro_archive = root / f"{tool.name}_integer_macro.a"
            run(tool, ["build", "-t", "staticlib", "--emit-header", "-o", str(macro_archive), str(macro_source)], root, env)
            macro_header = macro_archive.with_suffix(".h").read_text(encoding="utf-8")
            assert "valid(" in macro_header and all(name not in macro_header for name in integer_macros), macro_header
            consumer = root / f"{tool.name}_integer_macro.c"
            consumer.write_text(f'#include "{macro_archive.with_suffix(".h").name}"\nint main(void) {{ return valid(17) == 17 ? 0 : 1; }}\n')
            run(cc, ["-fsyntax-only", str(consumer)], root, env)
        runtime_env = dict(env)
        loader_var = "DYLD_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH"
        runtime_env[loader_var] = str(lib_dir) + os.pathsep + runtime_env.get(loader_var, "")
        source = root / "main.qq"
        source.write_text(
            'extern "qq_ffi_probe" probe() i32 uses io mem\n'
            'main() int uses io mem:\n'
            ' if probe()!=7: return 1\n'
            ' 0\n'
        )
        output = root / "built-app"
        run(qqc, ["build", "-t", "native", "-L", str(lib_dir), "-l", "qqprobe", "-o", str(output), str(source)], root, env)
        run(output, [], root, runtime_env)
        run(qqc, ["run", "-t", "native", f"-L{lib_dir}", "-lqqprobe", str(source)], root, runtime_env)

        large_source = root / "large.qq"
        payload = "A" * 600_000
        large_source.write_text(split_fixture(payload, 'extern "qq_ffi_probe" probe() i32 uses io mem\n'))
        emitted_c = root / "large.c"
        run(qqc, ["build", "-t", "c11", "-o", str(emitted_c), str(large_source)], root, env)
        assert emitted_c.stat().st_size > 512 * 1024, emitted_c.stat().st_size
        for tool in qq, qqc:
            split_output = split_compiler_env(tool, root, large_source, env, ("-L", str(lib_dir), "-lqqprobe"))
            printed = run(split_output, [], root, runtime_env).stdout
            assert printed == payload, f"{tool.name} split native output mismatch ({len(printed)} bytes)"

        bundled = root / "bundle app with spaces"
        (bundled / "src").mkdir(parents=True)
        (bundled / "include headers").mkdir()
        (bundled / "include headers" / "bridge.h").write_text("int qq_bundle_probe(void);\n")
        (bundled / "bridge.c").write_text(
            '#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 201112L\n#error C11 required\n#endif\n'
            '#ifndef __OPTIMIZE__\n#error optimized bundle compile required\n#endif\n'
            '#include "bridge.h"\nint qq_bundle_probe(void) { return 7; }\n'
        )
        (bundled / "qq.toml").write_text(
            'name = "bundle-app"\nversion = "0.1.0"\nentry = "src/main.qq"\n'
            '[link]\nc_sources = ["bridge.c"]\ninclude_dirs = ["include headers"]\n'
        )
        (bundled / "src" / "main.qq").write_text(
            'extern "qq_bundle_probe" probe() i32 uses io mem\n'
            'main() int uses io mem:\n'
            ' if probe()!=7: return 1\n'
            f' io.print("{payload}")\n'
            ' 0\n'
        )
        (bundled / "src/large-main.qq").write_text(
            split_fixture(payload, 'extern "qq_bundle_probe" probe() i32 uses io mem\n')
        )
        for tool in qq, qqc:
            output = split_compiler_env(tool, bundled, bundled / "src/large-main.qq", runtime_env, ("-O2",))
            printed = run(output, [], bundled, runtime_env).stdout
            assert printed == payload, f"{tool.name} split bundle output mismatch ({len(printed)} bytes)"
        external = root / "nested-header"
        external.mkdir()
        (external / "bridge.h").write_text("#define QQ_BUNDLE_VALUE 7\n")
        (bundled / "src" / "target").symlink_to(external, target_is_directory=True)
        nested = bundled / "src" / "sub"
        nested.mkdir()
        (nested / "bridge.c").write_text(
            '#include "../target/bridge.h"\nint qq_bundle_probe(void) { return QQ_BUNDLE_VALUE; }\n'
        )
        (bundled / "qq.toml").write_text(
            'name = "bundle-app"\nversion = "0.1.0"\nentry = "src/main.qq"\n'
            '[link]\nc_sources = ["src/sub/bridge.c"]\ninclude_dirs = ["include headers"]\n'
        )
        for tool in qq, qqc:
            rejected = run(tool, ["build", "-t", "native", "-o", str(bundled / "rejected"), "src/main.qq"], bundled, runtime_env, 1)
            assert "symlink:" in rejected.stderr, rejected.stderr
        (bundled / "src" / "target").unlink()
        (nested / "bridge.c").unlink()
        nested.rmdir()
        (bundled / "qq.toml").write_text(
            'name = "bundle-app"\nversion = "0.1.0"\nentry = "src/main.qq"\n'
            '[link]\nc_sources = ["bridge.c"]\ninclude_dirs = ["include headers"]\n'
        )
        (bundled / ".env-canary").touch()
        for tool in qq, qqc:
            excluded = bundled / f"env-excluded-{tool.name}"
            run(tool, ["build", "-t", "native", "-o", str(excluded), "src/main.qq"], bundled, runtime_env)
            assert run(excluded, [], bundled, runtime_env).stdout == payload
        (bundled / ".env-canary").unlink()
        nested_sensitive = bundled / "src" / ".ENV-canary"
        nested_sensitive.write_text("private marker\n")
        for tool in qq, qqc:
            rejected = run(tool, ["build", "-t", "native", "-o", str(bundled / "nested-rejected"), "src/main.qq"], bundled, runtime_env, 1)
            assert "link_sensitive_input" in rejected.stderr, rejected.stderr
        nested_sensitive.unlink()

        tests = root / "link_test.qq"
        tests.write_text(
            'extern "qq_ffi_probe" probe() i32 uses io mem\n'
            f'test "{LINK_CASE}": assert(probe()==7)\n'
        )
        link = ["-L", str(lib_dir), "-l", "qqprobe"]
        result = run(qqc, ["test", "--json", "-t", "native", *link, str(tests)], root, runtime_env)
        require_cases(result, [tests], LINK_CASE)
        diff_tests = root / "diff_test.qq"
        diff_tests.write_text('test "interpreter diff permits the native link pass": assert(true)\n')
        for tool in qq, qqc:
            result = run(tool, ["test", "--json", "--diff", "-t", "interp", *link, str(diff_tests)], root, runtime_env)
            require_cases(result, [diff_tests], "interpreter diff permits the native link pass")
            run(tool, ["run", "-t", "interp", "-L", str(lib_dir), "-l", "qqprobe", str(source)], root, env, 2)

        # Bad link metadata fails one root. The next still needs the CLI flags.
        broken = root / "broken" / "link_test.qq"
        broken.parent.mkdir()
        (broken.parent / "qq.toml").write_text('[link]\nlibs = []\n')
        shutil.copyfile(tests, broken)
        roots = [str(diff_tests), str(broken), str(tests)]
        for tool in qq, qqc:
            result = run(tool, ["test", "-t", "native", "--json", "-L", str(lib_dir), "-lqqprobe", *roots],
                         root, runtime_env, 1)
            report = json.loads(result.stdout)
            assert (report["total"], report["passed"], report["failed"]) == (3, 2, 1), report
            cases = report["cases"]
            assert [c["file"] for c in cases] == roots and [c["ok"] for c in cases] == [True, False, True], report
            assert cases[1]["name"] == "<link>" and "link_empty" in result.stdout + result.stderr, result

        for tool in qq, qqc:
            run(tool, ["build", "-t", "native", "-l:libqqprobe.a", str(source)], root, env, 2)
        rejected = run(
            qqc,
            ["build", "-t", "native", "-l-Wl,--whole-archive", "-o", str(root / "bad"), str(source)],
            root,
            env,
            2,
        )
        assert "invalid library name" in rejected.stderr, rejected.stderr
        manifests(qq, qqc, root, source, tests, lib_dir, runtime_env)
        static_archives(qq, qqc, cc, root, env)


        ffi_source = root / "ffi_lib.qq"
        ffi_source.write_text("add(value int) int: value\n")
        for tool in library_tools:
            for separator in ("\n", "\r"):
                output = root / f"bad{separator}EXPORTS{separator}Injected.c"
                run(tool, ["build", "-t", "dll", "--emit-def", "-o", str(output), str(ffi_source)], root, env)
                definition = output.with_suffix(".def").read_text(encoding="utf-8")
                assert definition == "EXPORTS\n    add\n", (tool, repr(separator), repr(definition))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, required=True)
    parser.add_argument("--qq", type=Path, default=Path(__file__).resolve().parents[1] / "bin/qq")
    args = parser.parse_args()
    check(args.qqc.resolve(), args.qq.resolve())
    print("PASS Stage 0 native -L/-l and paired manifest build, run, test, and rejection paths")
