#!/usr/bin/env python3
"""Exercise workspace discovery, shared resolution, dependency paths, and vendor materialization."""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check(qq: Path, root: Path) -> None:
    app = root / "apps" / "app"
    core = root / "libs" / "core"
    leaf = root / "libs" / "leaf"
    fixture = root / "tools" / "fixture"
    for package in (app, core, leaf, fixture):
        (package / "src").mkdir(parents=True)
    (root / "qq.toml").write_text('[workspace]\nmembers = ["./apps/app/", "libs/core", "libs/leaf", "tools/fixture"]\n')
    (app / "qq.toml").write_text(
        'name = "app"\nversion = "0.1.0"\nentry = "src/main.qq"\n'
        '[deps]\ncore = { path = "../../libs/core" }\nleaf = { path = "../../libs/leaf" }\n'
        '[dev-deps]\nfixture = { path = "../../tools/fixture" }\n'
    )
    (core / "qq.toml").write_text('name = "core"\nversion = "1.0.0"\n')
    (leaf / "qq.toml").write_text('name = "leaf"\nversion = "1.0.0"\n')
    (fixture / "qq.toml").write_text('name = "fixture"\nversion = "1.0.0"\n')
    (core / "src" / "lib.qq").write_text("value() int: 1\n")
    (fixture / "src" / "lib.qq").write_text("fixture_value() int: 2\n")
    (leaf / "src" / "main.qq").write_text("main() int: 0\n")
    (leaf / "src" / "leaf_test.qq").write_text('test "leaf member is discovered": assert(true)\n')
    (app / "src" / "main.qq").write_text(
        'import core\n'
        'test "app member imports a dependency from the workspace lock": assert(core.value() == 1)\n'
    )
    (app / "src" / "dev_fixture_test.qq").write_text(
        'import fixture\n'
        'test "app tests import a dev dependency from the workspace lock": assert(fixture.fixture_value() == 2)\n'
    )
    (core / "src" / "core_test.qq").write_text('test "core member is discovered": assert(true)\n')
    (fixture / "src" / "fixture_test.qq").write_text('test "dev member is discovered": assert(true)\n')

    env = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"), QQ_STD=str(ROOT / "std"))

    def run(*args: str, cwd: Path = root, ok: bool = True) -> subprocess.CompletedProcess[str]:
        p = subprocess.run([str(qq), *args], cwd=cwd, env=env, text=True, capture_output=True, timeout=60)
        assert (p.returncode == 0) == ok and not p.stderr, (args, p.returncode, p.stdout, p.stderr)
        return p

    result = json.loads(run("sync", "--json").stdout)
    assert result == {"ok": True, "n": 3, "cached": 0, "fetched": 3}, result
    lock = (root / "qq.lock").read_text()
    assert 'name = "core"' in lock and 'name = "fixture"' in lock and 'name = "leaf"' in lock
    (app / "qq.lock").write_text("# qq.lock v1\n")
    all_tests = json.loads(run("test", "--workspace", "--json").stdout)
    assert all_tests["total"] == all_tests["passed"] == 5, all_tests
    dev_main = app / "src" / "dev_only_main.qq"
    dev_main.write_text("import fixture\nmain() int: fixture.fixture_value()\n")
    rejected = subprocess.run(
        [str(qq), "build", "-t", "native", "-o", str(app / "dev-only"), "src/dev_only_main.qq"],
        cwd=app, env=env, text=True, capture_output=True, timeout=60
    )
    output = rejected.stdout + rejected.stderr
    assert rejected.returncode != 0 and "fixture" in output, (rejected.returncode, output)
    with tempfile.TemporaryDirectory(prefix="qq-shared-dev-") as tmp:
        case = Path(tmp)
        project = case / "app"
        dep = case / "core"
        (project / "src").mkdir(parents=True)
        (dep / "src").mkdir(parents=True)
        (project / "qq.toml").write_text(
            'name = "shared-deps"\nversion = "0.1.0"\n'
            '[deps]\ncore = { path = "../core" }\n'
            '[dev-deps]\ncore = { path = "../core" }\n'
        )
        (dep / "qq.toml").write_text('name = "core"\nversion = "1.0.0"\n')
        (dep / "src" / "lib.qq").write_text("value() int: 7\n")
        (project / "src" / "main.qq").write_text("import core\nmain() int: core.value()\n")
        (project / "src" / "test_case.qq").write_text(
            'import core\ntest "regular and dev edges share a package": assert(core.value() == 7)\n'
        )
        run("sync", "--json", cwd=project)
        produced = subprocess.run(
            [str(qq), "run", "-t", "interp", "src/main.qq"], cwd=project, env=env,
            text=True, capture_output=True, timeout=60
        )
        assert produced.returncode == 7 and not produced.stderr, (
            produced.returncode, produced.stdout, produced.stderr
        )
        tests = json.loads(run("test", "-t", "interp", "--json", "src/test_case.qq", cwd=project).stdout)
        assert tests["passed"] == tests["total"] == 1, tests
    chain = json.loads(run("why", "fixture", "--json").stdout)
    assert chain == {"ok": True, "path": ["fixture"]}, chain
    chain = json.loads(run("why", "leaf", "--json").stdout)
    assert chain == {"ok": True, "path": ["leaf"]}, chain
    run("pkg-verify", "--json")
    run("vendor")
    assert (root / "vendor" / "core" / "src" / "lib.qq").is_file()
    assert (root / "vendor" / "leaf" / "src" / "main.qq").is_file()
    assert (root / "vendor" / "fixture" / "src" / "lib.qq").is_file()
    run("vendor")
    assert json.loads(run("sync", "--locked", "--json").stdout) == {
        "ok": True, "n": 3, "cached": 3, "fetched": 0
    }
    assert json.loads(run("test", "--workspace", "--json", cwd=app).stdout) == all_tests
    extra = root / "extra"
    (extra / "src").mkdir(parents=True)
    (extra / "qq.toml").write_text('name = "extra"\nversion = "1.0.0"\n')
    run("add", "../../extra", cwd=app)
    assert 'extra = { path = "../../extra" }' in (app / "qq.toml").read_text()
    assert 'name = "extra"' in (root / "qq.lock").read_text()
    assert json.loads(run("why", "extra", "--json", cwd=app).stdout) == {
        "ok": True, "path": ["extra"]
    }
    run("add", "./extra", "--as", "root_extra")
    previous_lock = (root / "qq.lock").read_bytes()
    run("sync")
    assert (root / "qq.lock").read_bytes() == previous_lock
    # A path argument starts at the caller. The saved declaration starts at the project.
    manifest = (app / "qq.toml").read_text() + '[tool.build]\noptions = ["keep"]'
    before = manifest.replace("\n", "\r\n").encode()
    (app / "qq.toml").write_bytes(before)
    run("add", "../../../extra", "--as", "nested_extra", cwd=app / "src")
    assert 'nested_extra = { path = "../../extra" }' in (app / "qq.toml").read_text()
    run("rm", "nested_extra", cwd=app / "src")
    assert (app / "qq.toml").read_bytes() == before
    assert (root / "qq.lock").read_bytes() == previous_lock
    bad = subprocess.run(
        [str(qq), "test", "--workspace", "src/main.qq"], cwd=app, env=env,
        text=True, capture_output=True, timeout=60
    )
    assert bad.returncode == 2 and "do not pass explicit files" in bad.stderr, (bad.returncode, bad.stderr)

    workspace_test = ("test", "--workspace", "-t", "interp", "--json")

    def reject_test(cwd: Path, reason: str) -> None:
        result = subprocess.run(
            [str(qq), *workspace_test],
            cwd=cwd, env=env, text=True, capture_output=True, timeout=60,
        )
        assert result.returncode == 2 and not result.stdout and reason in result.stderr, result

    def reject_workspace(body: str, expected: str | None, make_member: bool = False) -> None:
        with tempfile.TemporaryDirectory(prefix="qq-workspace-invalid-", dir=root) as tmp:
            case = Path(tmp)
            (case / "qq.toml").write_text(body)
            if make_member:
                (case / "apps" / "api").mkdir(parents=True)
            p = subprocess.run(
                [str(qq), "sync", "--json"], cwd=case, env=env,
                text=True, capture_output=True, timeout=60
            )
            result = json.loads(p.stdout)
            if expected is None:
                expected = f"missing:{case / 'apps' / 'api' / 'qq.toml'}"
            assert p.returncode == 1 and not p.stderr, (p.returncode, p.stdout, p.stderr)
            assert result == {"ok": False, "err": expected}, result
            if expected == "workspace_missing_members":
                (case / "qq.lock").write_text("# qq.lock v1\n")
                for args in (("why", "fixture", "--json"), ("vendor", "--json")):
                    rejected = subprocess.run(
                        [str(qq), *args], cwd=case, env=env,
                        text=True, capture_output=True, timeout=60
                    )
                    assert rejected.returncode == 1 and not rejected.stderr, (
                        args, rejected.returncode, rejected.stdout, rejected.stderr
                    )
                    assert json.loads(rejected.stdout) == {"ok": False, "err": expected}, rejected.stdout

    reject_workspace('[workspace]\nmembers = ["../outside"]\n', "workspace_unsafe_member:../outside")
    reject_workspace(
        '[workspace]\nmembers = ["apps/api", "./apps/api"]\n',
        "workspace_duplicate_member:./apps/api",
    )
    reject_workspace('[workspace]\nversion = "1.0.0"\n', "workspace_missing_members")
    reject_workspace('[workspace]\nmembers = [1]\n', "workspace_bad_members")
    reject_workspace('[[workspace]]\nmembers = ["apps/api"]\n', "workspace_bad_table")
    reject_workspace('[workspace.extra]\nmembers = ["apps/api"]\n', "workspace_bad_table")
    reject_workspace('[workspace]\nmembers = ["apps/api"]\n', None, True)
    too_many = ",".join(f'"member-{i}"' for i in range(513))
    reject_workspace(f"[workspace]\nmembers = [{too_many}]\n", "workspace_member_count")

    # More than 512 requirements can resolve to just two distinct packages.
    with tempfile.TemporaryDirectory(prefix="qq-workspace-wide-", dir=root) as tmp:
        case = Path(tmp)
        members = [f"member{i}" for i in range(257)]
        (case / "qq.toml").write_text(f"[workspace]\nmembers = {json.dumps(members)}\n")
        for name in members:
            (case / name).mkdir()
            (case / name / "qq.toml").write_text(
                '[deps]\ncore={path="../../libs/core"}\nleaf={path="../../libs/leaf"}\n')
        assert json.loads(run("sync", "--json", cwd=case).stdout)["n"] == 2
        assert json.loads(run("sync", "--locked", "--json", cwd=case).stdout)["cached"] == 2

    # The single-line dependency editor must never leave a value continuation behind.
    for quote in ('"' * 3, "'" * 3):
        with tempfile.TemporaryDirectory(prefix="qq-workspace-value-") as tmp:
            case = Path(tmp)
            manifest = f'[deps]\r\ncore={quote}\r\n1.0.0{quote}\r\n[metadata]\r\ntag="keep"'
            (case / "qq.toml").write_bytes(manifest.encode())
            lock_bytes = b"# qq.lock v1\n"
            (case / "qq.lock").write_bytes(lock_bytes)
            for args in (("add", "core@1.1.0"), ("rm", "core")):
                result = json.loads(run(*args, "--json", cwd=case, ok=False).stdout)
                assert result == {"ok": False, "err": "bad_spec:core"}, result
                assert (case / "qq.toml").read_bytes() == manifest.encode()
                assert (case / "qq.lock").read_bytes() == lock_bytes

    for manifest in (
        "[ workspace\nmembers = [\"apps/api\"]\n",
        "workspace.members = [\"apps/api\"\n",
        "workspace = { members = [\"apps/api\"\n",
        "[\"workspace\"\nmembers = [\"apps/api\"]\n",
        "\"workspace\".members = [\"apps/api\"\n",
        "[\"workspace\nmembers = [\"apps/api\"]\n",
        "\"workspace.members = [\"apps/api\"\n",
        "\"\\u0077orkspace\".members = [\"apps/api\"\n",
    ):
        with tempfile.TemporaryDirectory(prefix="qq-workspace-malformed-parent-", dir=root) as tmp:
            case = Path(tmp)
            member = case / "apps" / "api"
            member.mkdir(parents=True)
            (case / "qq.toml").write_text(manifest)
            (member / "qq.toml").write_text('name = "api"\nversion = "1.0.0"\n')
            p = subprocess.run(
                [str(qq), "sync", "--json"], cwd=member, env=env,
                text=True, capture_output=True, timeout=60
            )
            assert p.returncode == 1 and not p.stderr, (p.returncode, p.stdout, p.stderr)
            assert json.loads(p.stdout) == {"ok": False, "err": "bad_workspace_manifest"}, p.stdout

    with tempfile.TemporaryDirectory(prefix="qq-workspace-malformed-unrelated-") as tmp:
        case = Path(tmp)
        child = case / "apps" / "standalone"
        child.mkdir(parents=True)
        (case / "qq.toml").write_text("name = [oops\n")
        (child / "qq.toml").write_text('name = "standalone"\nversion = "0.1.0"\n')
        result = json.loads(run("sync", "--json", cwd=child).stdout)
        assert result["ok"] and result["n"] == 0, result
        assert (child / "qq.lock").is_file() and not (case / "qq.lock").exists()

    with tempfile.TemporaryDirectory(prefix="qq-workspace-nonmember-", dir=root) as tmp:
        case = Path(tmp)
        member = case / "apps" / "app"
        unlisted = case / "tools" / "unlisted"
        member.mkdir(parents=True)
        unlisted.mkdir(parents=True)
        (case / "qq.toml").write_text('[workspace]\nmembers = ["apps/app"]\n')
        (member / "qq.toml").write_text('name = "app"\nversion = "0.1.0"\n')
        (unlisted / "qq.toml").write_text('name = "unlisted"\nversion = "0.1.0"\n')
        (unlisted / "src").mkdir()
        (unlisted / "src" / "main.qq").write_text("main() int: 0\n")
        p = subprocess.run(
            [str(qq), "sync", "--json"], cwd=unlisted, env=env,
            text=True, capture_output=True, timeout=60
        )
        assert p.returncode == 1 and not p.stderr, (p.returncode, p.stdout, p.stderr)
        assert json.loads(p.stdout) == {"ok": False, "err": "workspace_package_missing"}, p.stdout
        assert not (unlisted / "qq.lock").exists() and not (case / "qq.lock").exists()
        p = subprocess.run(
            [str(qq), "check", "--dead", "src/main.qq"], cwd=unlisted, env=env,
            text=True, capture_output=True, timeout=60
        )
        assert p.returncode == 1 and "workspace_package_missing" in p.stderr, (p.returncode, p.stderr)
        (member / "src").mkdir()
        (member / "src/main.qq").write_text('test "listed": assert(true)\n')
        reject_test(unlisted / "src", "workspace_package_missing")

    with tempfile.TemporaryDirectory(prefix="qq-workspace-symlink-manifest-", dir=root) as tmp:
        case = Path(tmp)
        workspace = case / "workspace"
        member = workspace / "apps" / "app"
        member.mkdir(parents=True)
        target = case / "workspace-target.toml"
        target.write_text('[workspace]\nmembers = ["apps/app"]\n')
        (workspace / "qq.toml").symlink_to(target)
        (member / "qq.toml").write_text('name = "app"\nversion = "0.1.0"\n')
        p = subprocess.run(
            [str(qq), "sync", "--json"], cwd=member, env=env,
            text=True, capture_output=True, timeout=60
        )
        assert p.returncode == 1 and not p.stderr, (p.returncode, p.stdout, p.stderr)
        result = json.loads(p.stdout)
        assert result["ok"] is False and result["err"].startswith("symlink:"), result
        assert not (member / "qq.lock").exists()

    with tempfile.TemporaryDirectory(prefix="qq-workspace-root-package-", dir=root) as tmp:
        case = Path(tmp)
        member = case / "apps" / "app"
        (case / "src").mkdir(parents=True)
        (member / "src").mkdir(parents=True)
        (case / "qq.toml").write_text('[workspace]\nmembers = ["apps/app"]\n')
        (member / "qq.toml").write_text('name = "app"\nversion = "0.1.0"\n')
        (member / "src" / "main.qq").write_text("main() int: 0\n")
        (case / "src" / "main.qq").write_text('test "root package is discovered": assert(true)\n')
        (member / "src" / "app_test.qq").write_text('test "workspace member is discovered": assert(true)\n')
        for cwd in (case, member):
            tests = json.loads(run(*workspace_test, cwd=cwd).stdout)
            assert tests["total"] == tests["passed"] == 2, tests
            assert {row["name"] for row in tests["cases"]} == {
                "root package is discovered", "workspace member is discovered",
            }, tests
        (case / "src" / "qq.toml").write_text('name = "standalone"\nversion = "0.1.0"\n')
        tests = json.loads(run(*workspace_test, cwd=case).stdout)
        assert tests["total"] == tests["passed"] == 1, tests
        assert tests["cases"][0]["name"] == "workspace member is discovered", tests

    with tempfile.TemporaryDirectory(prefix="qq-workspace-library-", dir=root) as tmp:
        case = Path(tmp)
        lib = case / "lib"
        src = lib / "code"
        src.mkdir(parents=True)
        workspace = '[workspace]\nmembers=["lib"]\n'
        package = 'name="lib"\nsrc="code"\n'
        (case / "qq.toml").write_text(workspace)
        (lib / "qq.toml").write_text(package)
        (src / "lib.qq").write_text('answer() int: 7\ntest "library": assert(answer()==7)\n')
        (src / "sibling.qq").write_text('test "sibling": assert(true)\n')
        tests = json.loads(run(*workspace_test, "--affected", "answer", cwd=src).stdout)
        assert tests["cases"] == [{"file": str(src.resolve() / "lib.qq"), "name": "library", "ok": True}], tests
        # Even an explicitly selected default path must exist.
        (lib / "qq.toml").write_text(package + '"entry" = "src/main.qq"\n')
        reject_test(case, "missing project entry")
        (lib / "qq.toml").write_text(package)
        (case / "qq.toml").write_text('entry="missing.qq"\n' + workspace)
        reject_test(lib, "missing.qq")
        (case / "qq.toml").write_text('name="suite"\n' + workspace)
        (case / "src").mkdir()
        (case / "src/lib.qq").write_text('test "root library": assert(true)\n')
        tests = json.loads(run(*workspace_test, cwd=lib).stdout)
        assert [row["name"] for row in tests["cases"]] == ["library", "sibling", "root library"], tests

    # A flat library can use either of the entry names accepted by imports.
    with tempfile.TemporaryDirectory(prefix="qq-workspace-flat-", dir=root) as tmp:
        case = Path(tmp)
        lib = case / "package"
        lib.mkdir()
        (case / "qq.toml").write_text('[workspace]\nmembers=["package"]\n')
        manifest = 'name="units"\n'
        (lib / "sibling.qq").write_text('test "sibling": assert(true)\n')
        for folder in ("vendor", "nested"):
            (lib / folder).mkdir()
            (lib / folder / "skip.qq").write_text('test "outside": assert(false)\n')
        (lib / "nested/qq.toml").write_text('name="nested"\n')
        for entry in ("lib.qq", "units.qq"):
            (lib / "qq.toml").write_text(manifest)
            (lib / entry).write_text('test "library": assert(true)\n')
            tests = json.loads(run(*workspace_test, cwd=case).stdout)
            assert sorted(row["name"] for row in tests["cases"]) == ["library", "sibling"], tests
            (lib / "qq.toml").write_text(manifest + f'entry="{entry}"\n')
            assert json.loads(run(*workspace_test, cwd=case).stdout) == tests
            (lib / "qq.toml").write_text(manifest + 'entry="absent.qq"\n')
            reject_test(case, "absent.qq")
            (lib / entry).unlink()

    # One imported definition reaches both clients and its own test. File identity
    # distinguishes equal labels in different roots.
    with tempfile.TemporaryDirectory(prefix="qq-workspace-affected-", dir=root) as tmp:
        case = Path(tmp).resolve()
        (case / "qq.toml").write_text('[workspace]\nmembers=["front","units","other"]\n')
        for name in ("front", "units", "other"):
            (case / name / "src").mkdir(parents=True)
            deps = '[deps]\nunits={path="../units"}\n' if name == "front" else ""
            (case / name / "qq.toml").write_text(f'name="{name}"\n' + deps)
        lib = case / "units/src/lib.qq"
        lib.write_text('scale() int: 7\ntest "library": assert(scale()==7)\n')
        (case / "other/src/main.qq").write_text('test "unrelated": assert(true)\n')
        expected = [(str(lib), "library")]
        for name in ("main.qq", "sibling.qq"):
            path = case / "front/src" / name
            path.write_text('import units as u\ntest "client": assert(u.scale()==7)\n')
            expected.append((str(path), "client"))
        run("sync", "--json", cwd=case)
        # An unrelated private module can have the same name as the member.
        (case / "other/src/units.qq").write_text('scale() int: 9\ntest "private": assert(false)\n')
        for selector in ("u.scale", "units.scale", "lib.scale"):
            tests = json.loads(run(*workspace_test, "--affected", selector, cwd=case).stdout)
            assert tests["total"] == tests["passed"] == len(expected), tests
            assert sorted((row["file"], row["name"]) for row in tests["cases"]) == sorted(expected), tests
        (case / "other/src/units.qq").unlink()
        assert json.loads(run(*workspace_test, "--affected", "scale", cwd=case).stdout)["passed"] == 3
        missing = subprocess.run(
            [qq, *workspace_test, "--affected", "absent"], cwd=case, env=env,
            text=True, capture_output=True, timeout=60,
        )
        assert missing.returncode == 1 and missing.stderr.count("function not found: absent") == 1, missing
        tests = json.loads(missing.stdout)
        assert tests["total"] == tests["failed"] == 1 and tests["cases"][0]["name"] == "<affected>", tests

    # Member, alias, receiver and nested-module names can collide independently.
    with tempfile.TemporaryDirectory(prefix="qq-workspace-affected-collisions-", dir=root) as tmp:
        case = Path(tmp).resolve()
        members = ("Widget", "Widget2", "app", "fx", "unit", "Widget/src/nested")
        (case / "qq.toml").write_text('[workspace]\nmembers=[' + ",".join(f'"{m}"' for m in members) + "]\n")
        for name in members:
            (case / name / "src").mkdir(parents=True)
        for name in ("Widget", "app", "fx", "unit"):
            (case / name / "qq.toml").write_text(f'name="{name}"\n')
        (case / "Widget2/qq.toml").write_text('name="Widget"\n')
        (case / "Widget/src/nested/qq.toml").write_text('name="nested"\n')
        (case / "Widget/src/lib.qq").write_text("helper() int: 0\n")
        (case / "Widget2/src/lib.qq").write_text('open() int: 2\ntest "package": assert(open()==2)\n')
        (case / "Widget/src/nested/src/lib.qq").write_text('ping() int: 8\ntest "nested": assert(ping()==8)\n')
        (case / "fx/src/lib.qq").write_text("finish() int: 3\n")
        (case / "unit/src/lib.qq").write_text(
            'struct Widget: value int\nWidget.open() int: 1\nWidget.finish() int: 2\nWidget.ping() int: 4\n'
            'test "method-open": assert(Widget{value=1}.open()==1)\n'
            'test "method-finish": assert(Widget{value=1}.finish()==2)\n'
            'test "method-ping": assert(Widget{value=1}.ping()==4)\n'
        )
        (case / "app/qq.toml").write_text(
            'name="app"\n[deps]\nfx={path="../fx"}\nunit={path="../unit"}\n'
        )
        (case / "app/src/main.qq").write_text(
            'import fx as Widget\nimport unit as u\n'
            'test "alias-finish": assert(Widget.finish()==3)\n'
            'test "client-open": assert(u.Widget{value=1}.open()==1)\n'
            'test "client-finish": assert(u.Widget{value=1}.finish()==2)\n'
            'test "client-ping": assert(u.Widget{value=1}.ping()==4)\n'
        )
        run("sync", "--json", cwd=case)
        for selector in ("Widget.open", "Widget.finish"):
            result = subprocess.run(
                [str(qq), *workspace_test, "--affected", selector],
                cwd=case, env=env, text=True, capture_output=True, timeout=60,
            )
            assert result.returncode == 1 and "ambiguous function" in result.stderr, result
        missing = subprocess.run(
            [str(qq), *workspace_test, "--affected", "Widget.ghost"],
            cwd=case, env=env, text=True, capture_output=True, timeout=60,
        )
        assert missing.returncode == 1 and "function not found" in missing.stderr, missing
        for selector, wanted in (
            ("Widget.ping", ["client-ping", "method-ping"]),
            ("unit.Widget.open", ["client-open", "method-open"]),
            ("unit.Widget.finish", ["client-finish", "method-finish"]),
        ):
            tests = json.loads(run(*workspace_test, "--affected", selector, cwd=case).stdout)
            assert tests["total"] == tests["passed"] == len(wanted), tests
            assert sorted(row["name"] for row in tests["cases"]) == wanted, tests

    with tempfile.TemporaryDirectory(prefix="qq-workspace-missing-lock-", dir=root) as tmp:
        case = Path(tmp)
        member = case / "apps" / "app"
        member.mkdir(parents=True)
        local = case / "libs" / "core"
        local.mkdir(parents=True)
        (case / "qq.toml").write_text('[workspace]\nmembers = ["apps/app"]\n')
        (member / "qq.toml").write_text(
            'name = "app"\nversion = "0.1.0"\n[deps]\ncore = { path = "../../libs/core" }\n'
        )
        (local / "qq.toml").write_text('name = "core"\nversion = "1.0.0"\n')
        (member / "qq.lock").write_text("# qq.lock v1\n")
        p = subprocess.run(
            [str(qq), "pkg-verify", "--json"], cwd=member, env=env,
            text=True, capture_output=True, timeout=60
        )
        assert p.returncode == 1 and not p.stderr, (p.returncode, p.stdout, p.stderr)
        assert json.loads(p.stdout) == {"ok": False, "err": "missing_lock"}, p.stdout

    with tempfile.TemporaryDirectory(prefix="qq-workspace-symlink-member-", dir=root) as tmp:
        case = Path(tmp)
        workspace = case / "workspace"
        workspace.mkdir()
        outside = case / "outside"
        member = outside / "api"
        member.mkdir(parents=True)
        (workspace / "linked").symlink_to(outside, target_is_directory=True)
        (workspace / "qq.toml").write_text('[workspace]\nmembers = ["linked/api"]\n')
        (member / "qq.toml").write_text('name = "escaped"\nversion = "1.0.0"\n')
        p = subprocess.run(
            [str(qq), "sync", "--json"], cwd=workspace, env=env,
            text=True, capture_output=True, timeout=60
        )
        assert p.returncode == 1 and not p.stderr, (p.returncode, p.stdout, p.stderr)
        result = json.loads(p.stdout)
        assert result["ok"] is False and result["err"].startswith("symlink:"), result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    with tempfile.TemporaryDirectory(prefix="qq-workspace-") as tmp:
        check(parser.parse_args().qq.resolve(), Path(tmp))
    print("PASS workspace discovery, shared lock, why, and vendor materialization")
