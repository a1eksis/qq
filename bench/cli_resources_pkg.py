"""Exercise local package paths, publication, help and resource limits."""
import json
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check_hardening(cli, tmp, base_env):
    def run_e(cur_env, *args, code=0, cwd=tmp):
        r = subprocess.run([cli, *args], cwd=cwd, env=cur_env, text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        assert r.returncode == code and r.stderr.endswith("\nlive=0\n"), (args, r.returncode, r.stderr[-400:])
        return r.stdout, r.stderr

    # PR #10: bounded metadata, package/edge/depth limits, and iterative cycle check.
    lim = tmp / "hard_limits"
    lim.mkdir()
    e = dict(base_env, QQ_CACHE=str(tmp / "hard_cache"))
    (lim / "main.qq").write_text("main(): _=0\n")
    (lim / "qq.toml").write_text('name="big"\n#' + "x" * (4 * 1024 * 1024) + "\n")
    _, err = run_e(e, "check", "main.qq", cwd=lim, code=1)
    assert "resolve_limit_metadata" in err, err
    out, _ = run_e(e, "sync", "--json", cwd=lim, code=1)
    assert json.loads(out)["err"] == "resolve_limit_metadata", out
    (lim / "qq.toml").write_text('name="lim"\n')
    (lim / "qq.lock").write_text("#" + "x" * (4 * 1024 * 1024 + 8) + "\n")
    out, _ = run_e(e, "list", "--json", cwd=lim, code=1)
    assert json.loads(out)["err"] == "resolve_limit_metadata", out
    sha0 = "0" * 64
    (lim / "qq.lock").write_text("".join(
        f'[[pkg]]\nname="p{i}"\nsource="path:p{i}"\nsha256="{sha0}"\ndeps=[]\n' for i in range(513)))
    out, _ = run_e(e, "list", "--json", cwd=lim, code=1)
    assert json.loads(out)["err"] == "resolve_limit_packages", out
    dep_arr = json.dumps([f"d{j}" for j in range(65)])
    (lim / "qq.lock").write_text("".join(
        f'[[pkg]]\nname="p{i}"\nsource="path:p{i}"\nsha256="{sha0}"\ndeps={dep_arr}\n' for i in range(64)))
    out, _ = run_e(e, "list", "--json", cwd=lim, code=1)
    assert json.loads(out)["err"] == "resolve_limit_edges", out
    (lim / "qq.lock").unlink()
    (lim / "qq.toml").write_text('name="lim"\n[deps]\n' + "".join(f'p{i}={{path="p{i}"}}\n' for i in range(513)))
    out, _ = run_e(e, "sync", "--json", cwd=lim, code=1)
    assert json.loads(out)["err"] == "resolve_limit_packages", out

    # Chain of depth 130 triggers resolve_limit_depth. A two-node cycle tests the iterative check.
    chain = tmp / "hard_chain"
    chain.mkdir()
    for i in range(131):
        d = chain / f"c{i}"
        d.mkdir()
        (d / "lib.qq").write_text("v() uint: 1\n")
        nxt = f'[deps]\nc{i + 1}={{path="../c{i + 1}"}}\n' if i < 130 else ""
        (d / "qq.toml").write_text(f'name="c{i}"\nversion="0.1.0"\n{nxt}')
    (chain / "qq.toml").write_text('name="root"\n[deps]\nc0={path="c0"}\n')
    out, _ = run_e(e, "sync", "--json", cwd=chain, code=1)
    assert json.loads(out)["err"] == "resolve_limit_depth", out
    cyc = tmp / "hard_cyc"
    for a, b in (("ca", "cb"), ("cb", "ca")):
        (cyc / a).mkdir(parents=True)
        (cyc / a / "lib.qq").write_text("v() uint: 1\n")
        (cyc / a / "qq.toml").write_text(f'name="{a}"\n[deps]\n{b}={{path="../{b}"}}\n')
    (cyc / "qq.toml").write_text('name="cyc"\n[deps]\nca={path="ca"}\n')
    out, _ = run_e(e, "sync", "--json", cwd=cyc, code=1)
    assert json.loads(out)["err"] == "cycle", out

    # PR #11: curl >= 8.4 version guard (zero network via stub curl on PATH).
    if os.name == "posix":
        fbin = tmp / "fake_curl_bin"
        fbin.mkdir()
        marker = tmp / "curl_dl_called"
        capp = tmp / "curl_app"
        capp.mkdir()
        (capp / "qq.toml").write_text('name="capp"\n')
        for ver_out, expect_dl in (
            ("curl 8.3.99 (test) libcurl/8.3.99", False),
            ("curl 8.4.0-DEV (test) libcurl/8.4.0-DEV", False),
            ("not-curl 8.4.0", False),
            ("curl 8.4.0 (test) libcurl/8.4.0", True),
        ):
            if marker.exists():
                marker.unlink()
            stub = fbin / "curl"
            stub.write_text(f'#!/bin/sh\nif [ "$2" = "--version" ]; then printf "%s\\n" "{ver_out}"; exit 0; fi\n'
                            f'touch "{marker}"\nexit 22\n')
            stub.chmod(0o755)
            ce = dict(e, PATH=f"{fbin}:{e.get('PATH', '')}")
            out, _ = run_e(ce, "add", "p=url:https://127.0.0.1/p.tgz", "--dry-run", "--json", cwd=capp, code=1)
            assert json.loads(out)["err"] == "curl_fail", (ver_out, out)
            assert marker.exists() == expect_dl, (ver_out, expect_dl)

        # PR #14: selfhost qq init confines project root and rejects symlinked src/root.
        for lib in (False, True):
            for kind in ("absolute", "relative", "nested", "dangling"):
                ibase = tmp / f"init_{kind}_{int(lib)}"
                iout = tmp / f"init_out_{kind}_{int(lib)}"
                ibase.mkdir()
                iout.mkdir()
                proj = ibase / "proj"
                proj.mkdir()
                ext = iout / "deep/src" if kind == "nested" else iout / "missing" if kind == "dangling" else iout
                if kind != "dangling":
                    ext.mkdir(parents=True, exist_ok=True)
                tgt = Path("../..") / iout.name if kind == "relative" else ext
                (proj / "src").symlink_to(tgt)
                args = ("init", "--lib", "proj") if lib else ("init", "proj")
                run_e(e, *args, cwd=ibase, code=1)
                out, err = run_e(e, *args, "--json", cwd=ibase, code=1)
                assert json.loads(out)["ok"] is False and err == "\nlive=0\n"
                assert not (ext / ("lib.qq" if lib else "main.qq")).exists(), (kind, lib)
                assert not (proj / "qq.toml").exists(), (kind, lib)
        rbase, rout = tmp / "init_root_link", tmp / "init_root_out"
        rbase.mkdir(); rout.mkdir()
        (rbase / "linked").symlink_to(rout)
        run_e(e, "init", "linked", cwd=rbase, code=1)
        out, err = run_e(e, "init", "linked", "--json", cwd=rbase, code=1)
        assert json.loads(out)["ok"] is False and err == "\nlive=0\n"
        assert not (rout / "qq.toml").exists()

        # PR #15: selfhost qq build atomically replaces output symlinks without touching targets.
        for tgt_kind, explicit, abs_link, existing in (
            ("c11", False, True, True), ("c11", True, False, False),
            ("x64-linux", True, True, True), ("x64-linux", False, False, False),
        ):
            pdir = tmp / f"pub_{tgt_kind}_{int(explicit)}_{int(abs_link)}_{int(existing)}"
            odir = tmp / f"pub_out_{tgt_kind}_{int(explicit)}_{int(abs_link)}_{int(existing)}"
            pdir.mkdir(); odir.mkdir()
            (pdir / "main.qq").write_text("main(): _=0\n")
            target = odir / "target"
            if existing:
                target.write_text("keep")
            ltarget = target if abs_link else Path("..") / odir.name / "target"
            oname = ("gen.c" if explicit else "a.c") if tgt_kind == "c11" else ("gen.bin" if explicit else "a.out")
            outp = pdir / oname
            outp.symlink_to(ltarget)
            bargs = ["build", "-t", tgt_kind] + (["-o", oname] if explicit else []) + ["main.qq"]
            run_e(e, *bargs, cwd=pdir)
            if existing:
                assert target.read_text() == "keep"
            else:
                assert not target.exists()
            assert not outp.is_symlink() and outp.is_file() and outp.stat().st_size > 0
        # Also test --emit-header and --emit-def symlink replacement.
        clib_dir, clib_out = tmp / "pub_clib", tmp / "pub_clib_out"
        clib_dir.mkdir(); clib_out.mkdir()
        (clib_dir / "lib.qq").write_text("add(a, b int) int: a + b\n")
        for fn in ("m.c", "m.h", "m.def"):
            t = clib_out / fn
            t.write_text("keep")
            (clib_dir / fn).symlink_to(t)
        run_e(e, "build", "-t", "dll", "--emit-header", "--emit-def", "-o", "m.c", "lib.qq", cwd=clib_dir)
        for fn in ("m.c", "m.h", "m.def"):
            assert (clib_out / fn).read_text() == "keep"
            assert not (clib_dir / fn).is_symlink() and (clib_dir / fn).is_file() and (clib_dir / fn).stat().st_size > 0


def check_help(qq, work, *, seed=False):
    """Check successful help on stdout and usage errors on stderr."""
    env = dict(os.environ, HOME=str(work), USERPROFILE=str(work),
               QQ_CACHE=str(work / "cache"), QQ_STD=str(ROOT / "std"))

    def run(*args, status=0):
        result = subprocess.run([str(qq), *args], env=env, capture_output=True, timeout=15)
        assert result.returncode == status, (args, result)
        if status == 0:
            assert result.stdout and not result.stderr, (args, result)
        else:
            assert result.stderr and not result.stdout, (args, result)
        return result

    top = run().stdout
    assert top.startswith(b"qq ")
    for args in [("-h",), ("--help",), ("help",)]:
        assert run(*args).stdout == top
    unknown = run("__unknown_command__", status=2)
    assert b"unknown" in unknown.stderr and top in unknown.stderr
    if seed:
        return
    commands = ("build run test t d check c sigs s explain sym find std impact refs context x "
                "map m verify v ownership cost safety audit doc fmt view init serve lsp update get "
                "add rm sync tidy list pkg-verify cache info").split()
    advertised = {}
    for row in top.decode().splitlines()[1:]:
        for item in row.split(" | "):
            names = item.split()[0].split("=")
            for name in names:
                advertised[name] = names[-1]
    assert set(commands) <= advertised.keys(), set(commands) - advertised.keys()
    for cmd, canonical in advertised.items():
        explicit = run("help", cmd).stdout
        if cmd != canonical:
            assert run("help", canonical).stdout == explicit, (cmd, canonical)
        expected = run("version").stdout if cmd == "version" else explicit
        for flag in ("-h", "--help"):
            assert run(cmd, flag).stdout == expected, (cmd, flag)
    run("help", "help")
    assert run("__unknown_command__", "--", "--help", status=2).stderr == unknown.stderr
    for args in [("help", "__unknown_command__"), ("__unknown_command__", "--help"), ("help", ""),
                 ("check", "--unknown-flag"), ("sigs", "--unknown-flag"), ("build", "--target")]:
        run(*args, status=2)


def check_publication(run, work, env):
    """Exercise the real package CLI through deterministic metadata rename failures."""
    if os.name != "posix":
        return
    work.mkdir()
    app, dep = work / "app", work / "unit"
    app.mkdir()
    dep.mkdir()
    (dep / "qq.toml").write_text('name="unit"\nversion="1.0.0"\n')
    (dep / "lib.qq").write_text("value() uint: 1\n")
    project, lock = app / "qq.toml", app / "qq.lock"
    original = b'name="app"\n# retain this comment\n'
    try:
        env["QQ_TEST_PKG_ROOT"] = str(app)
        for prior in (None, b"", b"# empty lock\n"):
            for cmd in ("add", "get"):
                project.write_bytes(original)
                lock.unlink(missing_ok=True)
                if prior is not None:
                    lock.write_bytes(prior)
                env["QQ_TEST_PKG_FAULT"] = "lock"
                result = json.loads(run(cmd, "../unit", "--json", cwd=app, code=1))
                assert result == dict(ok=False, err="rename_fail:" + str(lock)), result
                assert project.read_bytes() == original
                assert lock.read_bytes() == prior if prior is not None else not lock.exists()
                assert not list(app.glob("*.tmp.*"))
        env.pop("QQ_TEST_PKG_FAULT")
        run("add", "../unit", "--json", cwd=app)
        before = [(p.read_bytes(), p.stat().st_mtime_ns) for p in (project, lock)]
        env["QQ_TEST_PKG_FAULT"] = "lock"
        # Identical proposals avoid publication and preserve timestamps.
        run("get", "../unit", "--json", cwd=app)
        assert before == [(p.read_bytes(), p.stat().st_mtime_ns) for p in (project, lock)]
        result = json.loads(run("rm", "unit", "--json", cwd=app, code=1))
        assert result == dict(ok=False, err="rename_fail:" + str(lock)), result
        assert [p.read_bytes() for p in (project, lock)] == [data for data, _ in before]
        assert not list(app.glob("*.tmp.*"))
        env["QQ_TEST_PKG_FAULT"] = "rollback"
        result = json.loads(run("rm", "unit", "--json", cwd=app, code=1))
        assert result == dict(ok=False, err="rename_fail:" + str(lock) + " rollback_fail:" + str(project)), result
        assert "unit" not in project.read_text() and lock.read_bytes() == before[1][0]
        assert not list(app.glob("*.tmp.*"))
    finally:
        env.pop("QQ_TEST_PKG_ROOT", None)
        env.pop("QQ_TEST_PKG_FAULT", None)


def check_local_pkg_identity(qq, work):
    """Check local package identity across equivalent paths, lock drift, aliases, and resolver byte caps."""
    work.mkdir()
    app, alpha, beta, home, guard = (work / name for name in ("app", "alpha", "beta", "home", "guard"))
    for directory in (app, alpha, beta, home, guard):
        directory.mkdir()
    for name in ("git", "curl"):
        stub = guard / name
        stub.write_text('#!/bin/sh\nprintf "%s\\n" "$0" >> "$QQ_GUARD_LOG"\nexit 97\n')
        stub.chmod(0o755)
    config = home / "gitconfig"
    config.write_text("")
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home), QQ_CACHE=str(work / "cache"),
               QQ_STD=str(ROOT / "std"), QQ_REGISTRY=(work / "registry").as_uri(),
               GIT_CONFIG_GLOBAL=str(config), GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
               PATH=str(guard) + os.pathsep + os.environ.get("PATH", ""),
               QQ_GUARD_LOG=str(work / "guard.log"))
    (alpha / "qq.toml").write_text('name="alpha"\n[deps]\nbeta={path="../beta"}\n')
    manifest = 'name="beta"\nversion="1.0.0"\n'
    (beta / "qq.toml").write_text(manifest)
    (alpha / "lib.qq").write_text("value() uint: 1\n")
    (beta / "lib.qq").write_text("value() uint: 2\n")
    project, lock = app / "qq.toml", app / "qq.lock"

    def set_path(path, alias="beta"):
        project.write_text('name="app"\n[deps]\nalpha={path="../alpha"}\n'
                           + alias + "={path=" + json.dumps(path) + "}\n")

    def run(*args, status=0):
        result = subprocess.run([qq, *args], cwd=app, env=env, capture_output=True, text=True, timeout=30)
        assert result.returncode == status and not result.stderr, (args, result)
        return json.loads(result.stdout)

    for path in ("../beta", ".././beta", "./../beta", str(beta)):
        set_path(path)
        lock.unlink(missing_ok=True)
        assert run("sync", "--json")["n"] == 2
        pin = lock.read_bytes(), lock.stat().st_mtime_ns
        assert 'source = ' + json.dumps("path:" + path) in pin[0].decode()
        assert run("sync", "--locked", "--json") == dict(ok=True, n=2, cached=2, fetched=0)
        assert pin == (lock.read_bytes(), lock.stat().st_mtime_ns)
        # Equivalent manifest spelling keeps the existing pin and its timestamp.
        set_path("../beta")
        assert run("sync", "--locked", "--json")["n"] == 2
        assert pin == (lock.read_bytes(), lock.stat().st_mtime_ns)
    # Distinct directories keep distinct source identities even with identical bytes.
    other = work / "other"
    shutil.copytree(beta, other)
    set_path("../other")
    pin = lock.read_bytes(), lock.stat().st_mtime_ns
    assert run("sync", "--locked", "--json", status=1)["err"] == "drift:beta"
    assert pin == (lock.read_bytes(), lock.stat().st_mtime_ns)
    lock.unlink()
    assert run("sync", "--json", status=1)["err"] == "conflict:beta"
    assert not lock.exists()
    # A direct symlink stays rejected even when it points to the existing dependency.
    link = work / "linked"
    try:
        link.symlink_to(beta, target_is_directory=True)
    except (NotImplementedError, OSError):
        pass
    else:
        set_path("../linked")
        assert run("sync", "--json", status=1)["err"].startswith("symlink:")
        assert not lock.exists()
    # Different dependency names remain aliases, with separate lock entries.
    set_path("../beta", alias="units")
    assert run("sync", "--json")["n"] == 3
    assert [row["name"] for row in run("list", "--json")] == ["alpha", "beta", "units"]
    (beta / "qq.toml").write_text(manifest.replace("1.0.0", "2.0.0"))
    pin = lock.read_bytes(), lock.stat().st_mtime_ns
    assert run("sync", "--locked", "--json", status=1)["err"].startswith("drift:")
    assert pin == (lock.read_bytes(), lock.stat().st_mtime_ns)
    assert not (work / "guard.log").exists()

    # A resolution must cap the aggregate bytes retained from separate indexes.
    registry, indexed_app = work / "index_registry", work / "index_app"
    (registry / "index").mkdir(parents=True)
    indexed_app.mkdir()
    names = [f"p{i:02d}" for i in range(17)]
    manifest = ['name="indexed"', "[deps]"]
    index_bytes = 4 * 1024 * 1024
    for name in names:
        manifest.append(f'{name}="1.0.0"')
        package = registry / "dist" / name
        package.mkdir(parents=True)
        (package / "qq.toml").write_text(f'name="{name}"\nversion="1.0.0"\n')
        (package / "lib.qq").write_text("value() uint: 1\n")
        tail = (f'[[version]]\nnum="1.0.0"\nsource="dir:dist/{name}"\ndeps=[]\n').encode()
        body = b"#" + b"x" * (index_bytes - len(tail) - 2) + b"\n" + tail
        assert len(body) == index_bytes
        (registry / "index" / f"{name}.toml").write_bytes(body)
    (indexed_app / "qq.toml").write_text("\n".join(manifest) + "\n")
    index_env = dict(env, QQ_REGISTRY=registry.as_uri(), QQ_CACHE=str(work / "index_cache"))
    limited = subprocess.run([qq, "sync", "--json"], cwd=indexed_app, env=index_env,
                             capture_output=True, text=True, timeout=30)
    assert limited.returncode == 1 and not limited.stderr, limited
    assert json.loads(limited.stdout) == dict(ok=False, err="resolve_limit_index_bytes"), limited.stdout

    # Per-file manifest caps need a per-resolution retained-byte cap too.
    registry, manifest_app = work / "manifest_registry", work / "manifest_app"
    (registry / "index").mkdir(parents=True)
    manifest_app.mkdir()
    names = [f"m{i:02d}" for i in range(17)]
    manifest = ['name="manifested"', "[deps]"]
    metadata_bytes = 4 * 1024 * 1024
    for name in names:
        manifest.append(f'{name}="1.0.0"')
        package = registry / "dist" / name
        package.mkdir(parents=True)
        tail = f'name="{name}"\nversion="1.0.0"\n'.encode()
        body = b"#" + b"x" * (metadata_bytes - len(tail) - 2) + b"\n" + tail
        assert len(body) == metadata_bytes
        (package / "qq.toml").write_bytes(body)
        (package / "lib.qq").write_text("value() uint: 1\n")
        index = f'[[version]]\nnum="1.0.0"\nsource="dir:dist/{name}"\ndeps=[]\n'
        (registry / "index" / f"{name}.toml").write_text(index)
    (manifest_app / "qq.toml").write_text("\n".join(manifest) + "\n")
    manifest_env = dict(env, QQ_REGISTRY=registry.as_uri(), QQ_CACHE=str(work / "manifest_cache"))
    limited = subprocess.run([qq, "sync", "--json"], cwd=manifest_app, env=manifest_env,
                             capture_output=True, text=True, timeout=30)
    assert limited.returncode == 1 and not limited.stderr, limited
    assert json.loads(limited.stdout) == dict(ok=False, err="resolve_limit_metadata_bytes"), limited.stdout

    # The aggregate allowance must not widen the existing per-file limit.
    name = names[0]
    tail = f'name="{name}"\nversion="1.0.0"\n'.encode()
    body = b"#" + b"x" * (metadata_bytes + 1 - len(tail) - 2) + b"\n" + tail
    assert len(body) == metadata_bytes + 1
    (registry / "dist" / name / "qq.toml").write_bytes(body)
    (manifest_app / "qq.toml").write_text(f'name="single_manifest"\n[deps]\n{name}="1.0.0"\n')
    single_env = dict(manifest_env, QQ_CACHE=str(work / "single_manifest_cache"))
    limited = subprocess.run([qq, "sync", "--json"], cwd=manifest_app, env=single_env,
                             capture_output=True, text=True, timeout=30)
    assert limited.returncode == 1 and not limited.stderr, limited
    assert json.loads(limited.stdout) == dict(ok=False, err="resolve_limit_metadata"), limited.stdout

    # A prerelease needs a bound with the same core. Exercise identifier precedence
    # separately from latest, which must ignore even higher prereleases.
    registry, version_app = work / "version_registry", work / "version_app"
    (registry / "index").mkdir(parents=True)
    version_app.mkdir()
    prerelease = {
        "alpha": ("1.0.0-alpha.2", "1.0.0-alpha.10"),
        "prekind": ("1.0.0-alpha.10", "1.0.0-alpha.beta"),
        "wide": ("1.0.0-alpha.9999999999999999999", "1.0.0-alpha.18446744073709551616"),
    }
    cases = {name: (f">{lo}", [hi, lo], hi) for name, (lo, hi) in prerelease.items()}
    cases.update({
        "stable": ("latest", ["1.0.0-rc.1", "1.0.0", "2.0.0-rc.1"], "1.0.0"),
        "numeric": ("latest", ["1.0.9", "1.0.10"], "1.0.10"),
        "metadata": ("latest", ["v1.2.3+build.007"], "v1.2.3+build.007"),
    })
    manifest = ['name="versions"', "[deps]"]
    for name, (request, versions, _) in cases.items():
        manifest.append(f'{name}="{request}"')
        rows = []
        for version in versions:
            rel = f"dist/{name}/{version}"
            package = registry / rel
            package.mkdir(parents=True)
            (package / "qq.toml").write_text(f'name="{name}"\nversion="{version}"\n')
            (package / "lib.qq").write_text("value() uint: 1\n")
            rows.append(f'[[version]]\nnum="{version}"\nsource="dir:{rel}"\ndeps=[]\n')
        (registry / "index" / f"{name}.toml").write_text("\n".join(rows))
    (version_app / "qq.toml").write_text("\n".join(manifest) + "\n")
    version_env = dict(env, QQ_REGISTRY=registry.as_uri(), QQ_CACHE=str(work / "version_cache"))
    result = subprocess.run([qq, "sync", "--json"], cwd=version_app, env=version_env,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0 and not result.stderr, result
    assert json.loads(result.stdout)["n"] == len(cases), result.stdout
    lock_text = (version_app / "qq.lock").read_text()
    for name, (_, _, expected) in cases.items():
        assert f'name = "{name}"\nversion = "{expected}"' in lock_text, (name, expected, lock_text)

    # Invalid SemVer index entries must never participate in latest selection.
    bad_app = work / "bad_version_app"
    bad_app.mkdir()
    (bad_app / "qq.toml").write_text('name="bad_versions"\n[deps]\nbad="latest"\n')
    bad_index = registry / "index/bad.toml"
    invalid_versions = ("999999.0.0.0", "01.0.0", "1.0.0-alpha.01", "1.0.0-",
                        "1.0.0+", "1.0.0+build..x")
    for invalid in invalid_versions:
        bad_index.write_text(
            '[[version]]\nnum="1.0.0"\nsource="dir:dist/bad"\ndeps=[]\n'
            f'[[version]]\nnum="{invalid}"\nsource="dir:dist/bad"\ndeps=[]\n')
        bad_env = dict(env, QQ_REGISTRY=registry.as_uri(), QQ_CACHE=str(work / "bad_version_cache"))
        result = subprocess.run([qq, "sync", "--json"], cwd=bad_app, env=bad_env,
                                capture_output=True, text=True, timeout=30)
        assert result.returncode == 1 and not result.stderr, result
        assert json.loads(result.stdout) == dict(ok=False, err="idx_bad_version"), result.stdout
        assert not (bad_app / "qq.lock").exists()

    # Equal SemVer precedence must not make latest selection row-order dependent.
    duplicate_versions = (
        ("1.0.0", "v1.0.0"), ("v1.0.0", "1.0.0"),
        ("1.0.0+build.1", "1.0.0+build.2"), ("v1.0.0+build.2", "1.0.0+build.1"),
    )
    for case_index, versions in enumerate(duplicate_versions):
        bad_index.write_text("".join(
            f'[[version]]\nnum="{version}"\nsource="dir:dist/{version_index}"\ndeps=[]\n'
            for version_index, version in enumerate(versions)))
        duplicate_env = dict(env, QQ_REGISTRY=registry.as_uri(),
                             QQ_CACHE=str(work / f"duplicate_cache_{case_index}"))
        result = subprocess.run([qq, "sync", "--json"], cwd=bad_app, env=duplicate_env,
                                capture_output=True, text=True, timeout=30)
        assert result.returncode == 1 and not result.stderr, result
        assert json.loads(result.stdout) == dict(ok=False, err="idx_dup_ver:" + versions[1]), result.stdout
        assert not (bad_app / "qq.lock").exists()
