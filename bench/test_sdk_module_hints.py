#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check SDK module suggestions without changing command results."""

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path


def check(qq: Path, sdk: Path, work: Path) -> None:
    def run(*args: str, std: Path = sdk) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(qq), *args], cwd=work, env=dict(os.environ, QQ_STD=str(std)),
            capture_output=True, text=True, timeout=30, check=False,
        )

    def result(p: subprocess.CompletedProcess[str], code: int, *, hinted: bool = False,
               module: str = "std/collections") -> None:
        assert p.returncode == code, p
        assert ("Did you mean " in p.stderr) == hinted, p
        if hinted:
            assert module in p.stderr, p

    guide = run("guide", "std", "collectons")
    result(guide, 2, hinted=True)
    assert guide.stderr == ("qq guide std: no selection for 'collectons'. "
                            "Did you mean std/collections? Use qq doc --compact <mod> for an SDK module summary.\n")

    typo = "std/collectons.qq"
    listing = run("std", typo)
    result(listing, 1, hinted=True)
    assert not listing.stdout and "qq std: module not found: " + typo in listing.stderr, listing
    result(run("std", "std/tls_ne"), 1, hinted=True, module="std/tls_net")
    result(run("std", "std/tls_net"), 0)
    result(run("std", "std/_collections"), 1)
    structured = run("std", "--json", typo)
    result(structured, 1)
    assert not structured.stderr and json.loads(structured.stdout) == {
        "ok": False, "err": "qq std: module not found", "query": typo,
    }, structured

    for args in ((typo,), ("--compact", typo), ("std/collectons.deque_new",), ("std/vec", typo)):
        missing = run("doc", *args)
        result(missing, 1, hinted=True)
        assert not missing.stdout and "error[E001]" in missing.stderr, missing
    out = work / "api.html"
    out.write_text("previous output", encoding="utf-8")
    result(run("doc", "--html", "-o", str(out), typo), 1, hinted=True)
    assert out.read_text(encoding="utf-8") == "previous output"
    result(run("doc", "std/collections.zzzzzz"), 2)
    result(run("doc", "absent.qq", typo), 1)

    find = run("find", "STD/collectons.qq")
    result(find, 0, hinted=True)
    assert find.stdout == "no public std matches\n", find
    machine = run("find", "--json", typo)
    result(machine, 0)
    assert not machine.stderr and json.loads(machine.stdout) == [], machine
    result(run("find", "collectons"), 0)
    result(run("find", "std/collectons", "filter"), 0)
    hit = run("find", "std/filter")
    result(hit, 0)
    assert "filter(" in hit.stdout, hit

    result(run("std", "std/zzzzzzzzzz"), 1)
    result(run("std", "std/../collections"), 2)
    for args in (("std", "std/collections"), ("doc", "--compact", "std/collections"),
                 ("find", "std/collections")):
        exact = run(*args)
        result(exact, 0)
        assert "deque_new" in exact.stdout, exact

    local = work / typo
    local.parent.mkdir()
    local.write_text("local_choice() uint: 1\n", encoding="utf-8")
    choice = run("doc", "--no-deps", typo)
    result(choice, 0)
    assert "local_choice()" in choice.stdout, choice

    custom = work / "custom"
    custom.mkdir()
    (custom / "collections.qq").mkdir()
    result(run("std", "collectons", std=custom), 1)

    syntax = run("guide", "lang")
    result(syntax, 2)
    assert not syntax.stdout and syntax.stderr.splitlines() == [
        "usage: qq guide std [mod...]",
        "See SPEC.md in the SDK for language syntax.",
    ], syntax


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--qq", type=Path, default=Path("bin/qq"))
    p.add_argument("--std", type=Path, default=Path("std"))
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq sdk hints ") as tmp:
        check(args.qq.resolve(), args.std.resolve(), Path(tmp))
    print("SDK module hint checks passed")
