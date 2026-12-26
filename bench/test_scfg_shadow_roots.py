#!/usr/bin/env python3
"""Check which bodies participate in shadow replay for SDK and compiler roots."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from safety_cfg_parity import ROOT, compare


def check(binary, folder, files, expected, globals_expected, should_ok):
    options = dict(cwd=folder, env=dict(os.environ, QQ_STD=str(folder / "std")),
                   capture_output=True, text=True, timeout=30)
    command = [binary, "check", "--json"]
    if not expected:
        plain = subprocess.run([*command, *files], **options)
        assert plain.returncode == 0 and json.loads(plain.stdout)["ok"], (binary, files, plain)
    run = subprocess.run([*command, "--safety-cfg-shadow", *files], **options)
    data = json.loads(run.stdout)
    report = data["safety_cfg_shadow"]
    ok = should_ok
    assert (run.returncode, data["ok"], report["ok"], report["replay_ok"]) == (
        int(not ok), ok, ok, ok), (binary, files, data)
    assert report["fns_total"] == report["fns_solved"] == expected, (binary, files, report)
    assert report["globals_total"] == report["globals_solved"] == globals_expected, (binary, files, report)
    assert not report["findings_count"] and not data.get("errors"), (binary, files, data)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        sdk = folder / "std"
        sdk.mkdir()
        (sdk / "neighbor.qq").write_text("helper() uint: 9\n")
        (sdk / "probe.qq").write_text("import std/neighbor\nvalue() uint: neighbor.helper()\n")
        (folder / "user.qq").write_text("import std/probe\nmain() uint: probe.value()\n")
        (folder / "declaration_only.qq").write_text("struct Item: n uint\n")
        (folder / "global_only.qq").write_text("mut G uint = 1\n")
        groups = ("prs", "load", "lsp", "arena")
        for name in groups:
            (folder / f"{name}.qq").write_text("value() uint: 1\n")
        imports = "".join(f"import {name}\n" for name in groups)
        (folder / "compiler.qq").write_text(
            imports + "import std/probe\nmain() uint: prs.value()\n"
        )
        cases = (
            (["std/probe.qq"], 1, 0, True),
            (["std/probe"], 1, 0, True),
            ([str(sdk / "probe.qq")], 1, 0, True),
            (["user.qq"], 1, 0, True),
            (["user.qq", "std/probe.qq"], 2, 0, True),
            (["user.qq", "./user.qq"], 1, 0, True),
            (["compiler.qq"], 4, 0, True),
            (["compiler.qq", "std/probe.qq"], 5, 0, True),
            (["declaration_only.qq"], 0, 0, False),
            (["global_only.qq"], 0, 1, True),
        )
        for files, expected, globals_expected, should_ok in cases:
            pair = [check(binary, folder, files, expected, globals_expected, should_ok) for binary in binaries]
            if should_ok:
                compare(*pair)
        print(f"PASS {len(cases)} paired shadow root selections")


if __name__ == "__main__":
    main()
