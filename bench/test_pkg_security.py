#!/usr/bin/env python3
"""Security regression tests for package lockfile registry gating and safe relative paths."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run(qq: Path, args: list[str], cwd: Path, env: dict[str, str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(qq), *args],
        cwd=str(cwd),
        env=env,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def _make_tar_registry(root: Path, pkg_name: str = "demo", ver: str = "0.1.0", body: str = "val() int: 7\n") -> Path:
    reg = root / "reg"
    (reg / "index").mkdir(parents=True, exist_ok=True)
    (reg / "pkgs").mkdir(parents=True, exist_ok=True)
    src = root / f"src_{pkg_name}_{ver}"
    (src / "src").mkdir(parents=True, exist_ok=True)
    (src / "qq.toml").write_text(f'name = "{pkg_name}"\nversion = "{ver}"\n')
    (src / "src" / "lib.qq").write_text(body)
    tgz = reg / "pkgs" / f"{pkg_name}-{ver}.tar.gz"
    with tarfile.open(tgz, "w:gz") as tf:
        tf.add(src / "qq.toml", arcname=f"{pkg_name}/qq.toml")
        tf.add(src / "src" / "lib.qq", arcname=f"{pkg_name}/src/lib.qq")
    (reg / "index" / f"{pkg_name}.toml").write_text(
        f'[[version]]\nnum = "{ver}"\nsource = "tar:pkgs/{pkg_name}-{ver}.tar.gz"\n'
    )
    return reg


def check_lock_file_registry(qq: Path, std_dir: Path, tmp: Path) -> None:
    reg1 = _make_tar_registry(tmp / "r1")
    reg2 = _make_tar_registry(tmp / "r2")
    proj = tmp / "proj_lock_reg"
    (proj / "src").mkdir(parents=True)
    (proj / "qq.toml").write_text('name = "app"\nversion = "0.1.0"\n\n[deps]\ndemo = "0.1.0"\n')
    (proj / "src" / "main.qq").write_text("import demo\nmain() int: demo.val()\n")

    base_env = {k: v for k, v in os.environ.items() if k != "QQ_REGISTRY"}
    base_env["QQ_STD"] = str(std_dir)

    # 1. Explicit QQ_REGISTRY=file://... syncs and writes qq.lock.
    env_setup = dict(base_env, QQ_REGISTRY=f"file://{reg1}", QQ_CACHE=str(tmp / "c_setup"), QQ_HOME=str(tmp / "h_setup"))
    r0 = _run(qq, ["sync", "--json"], proj, env_setup)
    assert r0.returncode == 0, (r0.returncode, r0.stdout, r0.stderr)
    assert json.loads(r0.stdout)["fetched"] == 1, r0.stdout

    # 2. Cold cache with QQ_REGISTRY unset must refuse file:// registry embedded in qq.lock.
    env_unset = dict(base_env, QQ_CACHE=str(tmp / "c_unset"), QQ_HOME=str(tmp / "h_unset"))
    r1 = _run(qq, ["sync", "--json"], proj, env_unset)
    assert r1.returncode == 1, (r1.returncode, r1.stdout, r1.stderr)
    assert json.loads(r1.stdout)["err"] == "lock_file_registry_denied", r1.stdout

    # 3. Cold cache with uppercase FILE:// in qq.lock and QQ_REGISTRY unset must also be refused.
    lock_p = proj / "qq.lock"
    orig_lock = lock_p.read_text()
    lock_p.write_text(orig_lock.replace("registry:file://", "registry:FILE://", 1))
    r_upper = _run(qq, ["sync", "--json"], proj, dict(base_env, QQ_CACHE=str(tmp / "c_upper"), QQ_HOME=str(tmp / "h_upper")))
    assert r_upper.returncode == 1, (r_upper.returncode, r_upper.stdout, r_upper.stderr)
    assert json.loads(r_upper.stdout)["err"] == "lock_file_registry_denied", r_upper.stdout
    lock_p.write_text(orig_lock)

    # 4. Cold cache with a mismatched QQ_REGISTRY must also fail (drift) and never fetch reg1.
    env_other = dict(base_env, QQ_REGISTRY=f"file://{reg2}", QQ_CACHE=str(tmp / "c_other"), QQ_HOME=str(tmp / "h_other"))
    r_other = _run(qq, ["sync", "--json"], proj, env_other)
    assert r_other.returncode == 1, (r_other.returncode, r_other.stdout, r_other.stderr)
    assert json.loads(r_other.stdout)["err"] == "drift:demo", r_other.stdout

    # 5. Cold cache with matching QQ_REGISTRY (including trailing slash) succeeds.
    env_match = dict(base_env, QQ_REGISTRY=f"file://{reg1}/", QQ_CACHE=str(tmp / "c_match"), QQ_HOME=str(tmp / "h_match"))
    r_match = _run(qq, ["sync", "--json"], proj, env_match)
    assert r_match.returncode == 0, (r_match.returncode, r_match.stdout, r_match.stderr)
    assert json.loads(r_match.stdout)["fetched"] == 1, r_match.stdout

    # 6. Warm cache (--locked or sync) still works when QQ_REGISTRY is unset.
    env_warm = dict(base_env, QQ_CACHE=str(tmp / "c_setup"), QQ_HOME=str(tmp / "h_setup"))
    r_warm = _run(qq, ["sync", "--locked", "--json"], proj, env_warm)
    assert r_warm.returncode == 0, (r_warm.returncode, r_warm.stdout, r_warm.stderr)
    assert json.loads(r_warm.stdout) == {"ok": True, "n": 1, "cached": 1, "fetched": 0}, r_warm.stdout

    # 7. Cached package check/import with QQ_REGISTRY unset still works.
    r_chk = _run(qq, ["check", "src/main.qq"], proj, env_warm)
    assert r_chk.returncode == 0, (r_chk.returncode, r_chk.stdout, r_chk.stderr)


def check_manifest_rel_paths(qq: Path, std_dir: Path, tmp: Path) -> None:
    env = dict(os.environ, QQ_STD=str(std_dir))
    bad_cases = [
        ("win_con", "CON", "CON", "CON/main.qq"),
        ("win_con_lower", "con", "con", "con/main.qq"),
        ("win_con_ext", "Con.txt", "Con.txt", "Con.txt/main.qq"),
        ("win_prn", "a/PRN/b", "a/PRN/b", "a/PRN/b/main.qq"),
        ("win_aux", "a/aux.dir", "a/aux.dir", "a/aux.dir/main.qq"),
        ("win_nul", "NUL", "NUL", "NUL/main.qq"),
        ("win_com1", "a/COM1/b", "a/COM1/b", "a/COM1/b/main.qq"),
        ("win_lpt9", "lpt9.dir", "lpt9.dir", "lpt9.dir/main.qq"),
        ("win_con_space_ext", "CON .txt", "CON .txt", "CON .txt/main.qq"),
        ("win_nul_spaces_ext", "NUL   .dir", "NUL   .dir", "NUL   .dir/main.qq"),
        ("ctrl_tab", r"a\tb", "a\tb", r"a\tb/main.qq"),
        ("ctrl_soh", r"a\u0001b", "a\x01b", r"a\u0001b/main.qq"),
        ("ctrl_esc", r"a\u001bb", "a\x1bb", r"a\u001bb/main.qq"),
        ("ctrl_del", r"a\u007fb", "a\x7fb", r"a\u007fb/main.qq"),
        ("double_slash", "a//b", "a/b", "a/b/main.qq"),
        ("trailing_double_slash", "a//", "a", "a/main.qq"),
        ("leading_slash", "/a", "a", "a/main.qq"),
        ("parent_seg", "a/../b", "b", "b/main.qq"),
    ]
    for label, src_toml, fs_dir, entry_toml in bad_cases:
        d = tmp / f"bad_{label}"
        (d / fs_dir).mkdir(parents=True)
        main_qq = d / fs_dir / "main.qq"
        main_qq.write_text("main() int: 0\n")
        (d / "qq.toml").write_text(
            f'name = "app"\nversion = "0.1.0"\nsrc = "{src_toml}"\nentry = "{entry_toml}"\n'
        )
        r = _run(qq, ["check", str(main_qq)], d, env)
        assert r.returncode != 0, f"expected rejection for {label}, got rc=0"
        assert "invalid" in r.stderr, (label, r.stderr)

    # Also verify rejection when only `entry` is unsafe (e.g. CON.qq or a//main.qq).
    for label, entry_toml in [
        ("entry_con_qq", "src/CON.qq"),
        ("entry_nul_space_qq", "src/NUL .qq"),
        ("entry_tab", r"src/m\tain.qq"),
        ("entry_double_slash", "src//main.qq"),
    ]:
        d = tmp / f"bad_ent_{label}"
        (d / "src").mkdir(parents=True)
        main_qq = d / "src" / "main.qq"
        main_qq.write_text("main() int: 0\n")
        (d / "qq.toml").write_text(f'name = "app"\nversion = "0.1.0"\nsrc = "src"\nentry = "{entry_toml}"\n')
        r = _run(qq, ["check", str(main_qq)], d, env)
        assert r.returncode != 0 and "invalid entry path" in r.stderr, (label, r.returncode, r.stderr)

    # Verify legitimate non-reserved paths, `./` prefix, single trailing `/`, and `src = "."` still work.
    ok_cases = [
        ("plain", "src", "src", "src/main.qq"),
        ("dot_slash", "./src", "src", "./src/main.qq"),
        ("trailing_slash", "src/", "src", "src/main.qq"),
        ("dot_root", ".", ".", "main.qq"),
        ("console", "CONSOLE", "CONSOLE", "CONSOLE/main.qq"),
        ("null_word", "NULL", "NULL", "NULL/main.qq"),
        ("com0", "COM0", "COM0", "COM0/main.qq"),
        ("com10", "COM10", "COM10", "COM10/main.qq"),
        ("dot_con", ".con", ".con", ".con/main.qq"),
        ("connect", "a/connect/b", "a/connect/b", "a/connect/b/main.qq"),
    ]
    for label, src_toml, fs_dir, entry_toml in ok_cases:
        d = tmp / f"ok_{label}"
        (d / fs_dir).mkdir(parents=True, exist_ok=True)
        main_qq = d / fs_dir / "main.qq"
        main_qq.write_text("main() int: 0\n")
        (d / "qq.toml").write_text(
            f'name = "app"\nversion = "0.1.0"\nsrc = "{src_toml}"\nentry = "{entry_toml}"\n'
        )
        r = _run(qq, ["check", str(main_qq)], d, env)
        assert r.returncode == 0, (label, r.returncode, r.stdout, r.stderr)


def check_tar_and_pkg_src_paths(qq: Path, std_dir: Path, tmp: Path) -> None:
    # Verify pkg_cache.dir_src_dir rejects Windows device names, controls, and repeated slashes in cached package qq.toml,
    # and pkg_fetch rejects unsafe tar archive entry paths.
    base_env = {k: v for k, v in os.environ.items() if k != "QQ_REGISTRY"}
    base_env["QQ_STD"] = str(std_dir)

    for label, src_toml, fs_dir in [
        ("pkg_src_con", "CON", "CON"),
        ("pkg_src_nul_space", "NUL .dir", "NUL .dir"),
        ("pkg_src_tab", r"a\tb", "a\tb"),
        ("pkg_src_del", r"a\u007fb", "a\x7fb"),
        ("pkg_src_double_slash", "a//b", "a/b"),
    ]:
        work = tmp / f"pkg_{label}"
        dep = work / "dep"
        (dep / fs_dir).mkdir(parents=True)
        (dep / "qq.toml").write_text(f'name = "dep"\nversion = "0.1.0"\nsrc = "{src_toml}"\n')
        (dep / fs_dir / "lib.qq").write_text("val() int: 7\n")
        app = work / "app"
        (app / "src").mkdir(parents=True)
        (app / "qq.toml").write_text('name = "app"\nversion = "0.1.0"\n[deps]\ndep = { path = "../dep" }\n')
        (app / "src" / "main.qq").write_text("import dep\nmain() int: dep.val()\n")
        env = dict(base_env, QQ_CACHE=str(work / "cache"), QQ_HOME=str(work / "home"))
        rs = _run(qq, ["sync", "--json"], app, env)
        assert rs.returncode == 1, (label, rs.returncode, rs.stdout, rs.stderr)
        err = json.loads(rs.stdout)["err"]
        assert err.startswith("unsafe_src:"), (label, err)

    for label, bad_arcname in [
        ("tar_con", "demo/CON.qq"),
        ("tar_nul_space", "demo/NUL .qq"),
        ("tar_tab", "demo/a\tb.qq"),
        ("tar_del", "demo/a\x7fb.qq"),
        ("tar_double_slash", "demo//lib.qq"),
    ]:
        work = tmp / f"tar_{label}"
        reg = work / "reg"
        (reg / "index").mkdir(parents=True)
        (reg / "pkgs").mkdir(parents=True)
        dummy = work / "dummy.qq"
        dummy.write_text("val() int: 1\n")
        tgz = reg / "pkgs" / "demo-0.1.0.tar.gz"
        with tarfile.open(tgz, "w:gz", format=tarfile.USTAR_FORMAT) as tf:
            tf.add(dummy, arcname=bad_arcname)
        (reg / "index" / "demo.toml").write_text(
            '[[version]]\nnum = "0.1.0"\nsource = "tar:pkgs/demo-0.1.0.tar.gz"\n'
        )
        proj = work / "proj"
        proj.mkdir()
        (proj / "qq.toml").write_text('name = "app"\n[deps]\ndemo = "0.1.0"\n')
        env = dict(base_env, QQ_REGISTRY=f"file://{reg}", QQ_CACHE=str(work / "cache"), QQ_HOME=str(work / "home"))
        r = _run(qq, ["sync", "--json"], proj, env)
        assert r.returncode == 1, (label, r.returncode, r.stdout, r.stderr)
        err = json.loads(r.stdout)["err"]
        assert err in ("bad_tar", "tar_unsafe_path"), (label, err)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    ap.add_argument("--std", type=Path, default=ROOT / "std")
    args = ap.parse_args()
    qq = args.qq.resolve()
    std_dir = args.std.resolve()
    with tempfile.TemporaryDirectory(prefix="qq_pkg_sec_") as td:
        tmp = Path(td)
        check_lock_file_registry(qq, std_dir, tmp)
        check_manifest_rel_paths(qq, std_dir, tmp)
        check_tar_and_pkg_src_paths(qq, std_dir, tmp)
    print("Package manager security checks passed")


if __name__ == "__main__":
    main()
