"""Exercise provisional registry artifacts and index parsing during MVS."""

import json
import subprocess


def check_provisional_artifacts(project, package):
    old, new = "1.0.0", "1.1.0"
    registry = project.registry
    package(registry, "parent", deps=[f"child@>={new}"])
    package(registry, "child", old, deps=["missing@1.0.0"])
    package(registry, "child", new)
    (registry / f"pkgs/parent-{old}/lib.qq").write_text("import child\nvalue() int: child.value()\n")

    # Neither an unused child index nor a missing retired artifact blocks sync.
    project.select("orphan", parent=old, child="^1.0.0")
    project.sync(parent=old, child=new)
    (registry / f"pkgs/child-{old}").rename(project.base / "unavailable")
    project.select("orphan-dev", parent=old)
    with project.doc.open("a") as doc:
        doc.write('[dev-deps]\nchild = "^1.0.0"\n')
    project.sync(parent=old, child=new)
    project.check()

    # A missing artifact for the final minimum stays an error.
    project.select("required-artifact", child="^1.0.0")
    before = project.snapshot()
    result = subprocess.run([project.qq, "sync", "--json"], cwd=project.app,
                            env=project.config, text=True, capture_output=True, timeout=30)
    assert result.returncode == 1 and not result.stderr, result
    error = json.loads(result.stdout)["err"]
    assert error.startswith("missing:") and error.replace("\\", "/").endswith(f"/child-{old}"), error
    assert before == project.snapshot(), "failed sync changed the manifest or lock"

    # An unavailable child of a retired release must disappear on the next pass.
    package(registry, "root", deps=[f"later@{old}"])
    package(registry, "later", deps=[f"switch@>={new}"])
    package(registry, "switch", old, deps=[f"stranded@{old}"])
    package(registry, "switch", new)
    package(registry, "stranded", old)
    (registry / f"pkgs/stranded-{old}").rename(project.base / "stranded-unavailable")
    project.select("retired-branch", root=old, switch="^1.0.0")
    project.sync(root=old, later=old, switch=new)

    # A cold pin cannot recover from a malformed index by keeping a parsed prefix.
    package(registry, "needs_new", deps=[f"source@>={new}"])
    package(registry, "source", old)
    package(registry, "source", new)
    project.select("cold-index", source=old)
    project.sync(source=old)
    project.cache.rename(project.base / "warm-cache")
    with (registry / "index/source.toml").open("a") as index:
        index.write(f'[[version]]\nnum="{new}"\nsource="dir:pkgs/source-{new}"\n')
    project.select("cold-index", needs_new=old, source="^1.0.0")
    before = project.snapshot()
    project.cmd("sync", fail=f"idx_dup_ver:{new}")
    assert before == project.snapshot(), "failed sync changed the manifest or lock"
