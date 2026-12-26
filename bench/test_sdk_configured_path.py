#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check configured SDK path selection in native checks and the named catalogue."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def check(compiler: Path, work: Path, chosen: Path) -> list[str]:
    failures = []
    checked = 0

    def expect(sdk, args, status, match):
        nonlocal checked
        checked += 1
        p = subprocess.run(
            [compiler, *args], cwd=work, env=dict(os.environ, QQ_STD=sdk, QQ_NO_CACHE="1"),
            capture_output=True, text=True, timeout=30,
        )

        if p.returncode != status or not match(p):
            failures.append(f"{compiler.name} QQ_STD={sdk!r} {' '.join(args)}: {p!r}")

    cases = (
        ("jump/../release/sdk", "physical_sdk", "lexical_sdk"),
        ("./chosen/../chosen/.", "chosen_sdk", "default_sdk"),
        ("selected-link", "chosen_sdk", "default_sdk"),
        ("./selected-link/.", "chosen_sdk", "default_sdk"),
        ("missing/../chosen", "default_sdk", "chosen_sdk"),
    )
    for sdk, hit, miss in cases:
        for mod, found in ((hit, True), (miss, False)):
            query = f"std/{mod}"
            (work / "probe.qq").write_text(
                f"import {query}\nlocal_value() uint: {mod}.sdk_value()\n", encoding="utf-8",
            )
            expect(sdk, ("check", "--json", "probe.qq"), int(not found),
                   lambda p: not p.stderr and json.loads(p.stdout)["ok"] is found)

            def named(p):
                data = json.loads(p.stdout)
                if not found:
                    return not p.stderr and data.get("ok") is False and data.get("query") == query
                return not p.stderr and [m["name"] for m in data["modules"]] == [mod]

            expect(sdk, ("std", "--json", query), int(not found), named)

    marker = chosen / "_sdk.qq"
    marker.write_text('const _SDK_VERSION = "99.2.0"\n', encoding="utf-8")
    try:
        for sdk, normalized in (("./chosen/../chosen/.", "chosen"),
                                ("./selected-link/.", str(chosen))):
            spelling = sdk if compiler.name == "qqc" else normalized
            expect(sdk, ("check", "--json", "probe.qq"), 1,
                   lambda p: f"incompatible stdlib in '{spelling}'" in p.stdout + p.stderr)
    finally:
        marker.unlink()

    print(f"{compiler.name} configured SDK paths: {checked - len(failures)}/{checked} passed")
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("qq", "qqc"):
        parser.add_argument(f"--{flag}", type=lambda arg: Path(arg).resolve(), required=True)
    parser.add_argument("--std", type=Path, default=Path("std"))
    args = parser.parse_args()
    if os.name != "posix":
        print("Configured SDK symlink check skipped outside POSIX")
        return

    with tempfile.TemporaryDirectory(prefix="qq sdk selection ") as tmp:
        root = Path(tmp).resolve()
        work = root / "work"
        work.mkdir()
        chosen = work / "chosen"
        (root / "physical" / "version" / "child").mkdir(parents=True)
        for folder, mod in (
            (root / "physical" / "version" / "release" / "sdk", "physical_sdk"),
            (root / "lexical" / "sdk", "lexical_sdk"),
            (root / "install" / "std", "default_sdk"),
            (chosen, "chosen_sdk"),
        ):
            folder.mkdir(parents=True)
            (folder / f"{mod}.qq").write_text("sdk_value() uint: 6\n", encoding="utf-8")
        (work / "jump").symlink_to("../physical/version/child", target_is_directory=True)
        (work / "release").symlink_to("../lexical", target_is_directory=True)
        (work / "selected-link").symlink_to("chosen", target_is_directory=True)

        install = root / "install"
        shutil.copy2(args.std / "math.qq", install / "std" / "math.qq")
        failures = []
        for src, dest in ((args.qq, install / "bin" / "qq"),
                          (args.qqc, install / "target" / "release" / "qqc")):
            dest.parent.mkdir(parents=True)
            shutil.copy2(src, dest)
            failures += check(dest, work, chosen)

    if failures:
        raise SystemExit("\n".join(failures))


if __name__ == "__main__":
    main()
