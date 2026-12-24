#!/usr/bin/env python3
"""Compare package listings and signatures with the cached source used by sync."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check(qq: Path, root: Path) -> None:
    app, pkg, cache = root / "app", root / "fixture", root / "cache"
    app.mkdir()
    (pkg / "src").mkdir(parents=True)
    (pkg / "qq.toml").write_text('name="fixture"\nversion="1.0.0"\n')
    (pkg / "src/lib.qq").write_text("val() uint: 7\n")
    (pkg / "src/helpers.qq").write_text('_emit() uses io: puts("hi")\n')
    (app / "qq.toml").write_text('name="app"\n[deps]\nalpha={path="../fixture"}\nomega={path="../fixture"}\n')
    settings = dict(QQ_CACHE=str(cache), QQ_HOME=str(root / "home"), QQ_STD=str(ROOT / "std"))

    def run(*args, code=0):
        r = subprocess.run([qq, *args], cwd=app, env=settings, capture_output=True, text=True, timeout=30)
        assert r.returncode == code, (args, r)
        if code == 0 or "--json" in args:
            assert not r.stderr, (args, r)
            return json.loads(r.stdout) if "--json" in args else r.stdout
        assert not r.stdout, (args, r)
        return r.stderr

    def reject(*args):
        data = run(*args, "--json", code=1)
        assert data == {"ok": False, "err": data["err"]}, data
        assert run(*args, code=1) == f'err {data["err"]}\n'
        return data["err"]

    assert run("sync", "--json")["n"] == 2
    entry, = (cache / "sha256").iterdir()
    sha = entry.name[:12]
    rows = [dict(name=name, ver="1.0.0", sha=sha, uses="io") for name in ("alpha", "omega")]
    assert run("list", "--json") == rows
    text = f"alpha 1.0.0 io {sha}\nomega 1.0.0 io {sha}\n"
    assert run("list") == text
    info = ("info", "omega")
    assert run(*info, "--json") == dict(rows[1], sha256=entry.name, sigs=["lib.val() uint"])
    assert run(*info) == f"omega@1.0.0 sha={sha} uses=io\nlib.val() uint\n"

    # A cold list can still read the lock. Info needs source for signatures.
    settings["QQ_CACHE"] = str(root / "cold")
    assert run("list", "--json") == [dict(row, cached=False) for row in rows]
    assert run("list") == text.replace(sha, sha + " [uncached]")
    assert reject(*info) == "cache_missing"
    settings["QQ_CACHE"] = str(cache)

    # Both aliases share a tree. Check the second record before printing the first.
    lock = app / "qq.lock"
    original = lock.read_text()
    head, key, tail = original.rpartition('effects = "io"')
    assert key
    changed = head + 'effects = "pure"' + tail
    lock.write_text(changed)
    for args in (("list",), info, ("pkg-verify",), ("sync", "--locked")):
        assert reject(*args) == "lock_effects_mismatch:omega=io"
        assert lock.read_text() == changed

    lock.write_text(original)
    (entry / "src/lib.qq").write_text("val() uint: 8\n")
    for args in (("list",), info):
        assert reject(*args).startswith("sha_mismatch:")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    with tempfile.TemporaryDirectory(prefix="qq-pkg-effects-") as tmp:
        check(parser.parse_args().qq.resolve(), Path(tmp))
    print("PASS cached effects, aliases, signatures and cold list in text and JSON")
