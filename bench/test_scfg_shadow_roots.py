#!/usr/bin/env python3
"""Check which bodies participate in shadow replay for SDK and compiler roots."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from safety_cfg_parity import ROOT, compare


def check(binary, folder, files, expected, globals_expected, should_ok, *, trusted_sdk):
    env = os.environ.copy()
    if trusted_sdk:
        env["QQ_STD"] = str(folder / "std")
    else:
        env.pop("QQ_STD", None)
    options = dict(cwd=folder, env=env, capture_output=True, text=True, timeout=30)
    command = [binary, "check", "--no-cache", "--json"]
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
    assert report["fns_lowered"] == report["fns_converged"] == expected, (binary, files, report)
    assert report["globals_total"] == report["globals_solved"] == globals_expected, (binary, files, report)
    assert report["globals_lowered"] == report["globals_converged"] == globals_expected, (binary, files, report)
    assert (report["ops"] > 0) == bool(expected or globals_expected), (binary, files, report)
    assert not report["findings_count"] and not data.get("errors"), (binary, files, data)
    return report


def check_standard_root(binary, source, *, clean):
    options = dict(cwd=ROOT, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                   capture_output=True, text=True, timeout=60)
    result = subprocess.run([binary, "check", "--no-cache", "--json", "--safety-cfg-shadow", str(source)], **options)
    data = json.loads(result.stdout)
    report = data["safety_cfg_shadow"]
    assert result.returncode == 0 and data["ok"] and report["ok"], (binary, source, data)
    assert report["fns_total"] > 0, (binary, source, report)
    assert report["fns_total"] == report["fns_lowered"] == report["fns_solved"], (binary, source, report)
    assert report["replay_ok"] and report["summaries_converged"], (binary, source, report)
    assert not data.get("errors"), (binary, source, data)
    assert all((ROOT / row["primary"]["file"]).resolve() == source for row in report["findings"]), (binary, source, report)
    if clean:
        assert report["findings_count"] == 0, (binary, source, report)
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
        (sdk / "global_only.qq").write_text("mut G uint = 1\n")
        (folder / "user.qq").write_text("import std/probe\nmain() uint: probe.value()\n")
        (folder / "import_only.qq").write_text("import std/global_only\n")
        (folder / "local_import_only.qq").write_text("import global_only\n")
        (folder / "user_importing_global.qq").write_text(
            "import std/global_only\nmain() uint: 1\n"
        )
        (folder / "declaration_only.qq").write_text("struct Item: n uint\n")
        (folder / "global_only.qq").write_text("mut G uint = 1\n")
        groups = ("prs", "load", "lsp", "arena")
        for name in groups:
            (folder / f"{name}.qq").write_text("value() uint: 1\n")
        imports = "".join(f"import {name}\n" for name in groups)
        (folder / "compiler.qq").write_text(
            imports + "import std/probe\nimport std/global_only\nmain() uint: prs.value()\n"
        )
        cases = (
            (["std/probe.qq"], 1, 0, True),
            (["std/probe"], 1, 0, True),
            ([str(sdk / "probe.qq")], 1, 0, True),
            (["user.qq"], 1, 0, True),
            (["import_only.qq"], 0, 0, False),
            (["local_import_only.qq"], 0, 1, True),
            (["user_importing_global.qq"], 1, 0, True),
            (["user_importing_global.qq", "std/global_only.qq"], 1, 1, True),
            (["user.qq", "std/probe.qq"], 2, 0, True),
            (["user.qq", "./user.qq"], 1, 0, True),
            (["compiler.qq"], 4, 1, True),
            (["compiler.qq", "std/probe.qq"], 5, 1, True),
            (["declaration_only.qq"], 0, 0, False),
            (["global_only.qq"], 0, 1, True),
            (["std/global_only.qq"], 0, 1, True),
        )
        fallback_cases = (
            (["user.qq"], 3, 0, True),
            (["compiler.qq"], 4, 1, True),
            (["compiler.qq", "user.qq"], 4, 1, True),
            (["compiler.qq", "std/probe"], 5, 1, True),
        )
        # Keep the fixture SDK outside the executable-relative search paths.
        relocated_dir = folder / "relocated" / "lib" / "qq" / "bin"
        relocated_dir.mkdir(parents=True)
        relocated = tuple(shutil.copy2(binary, relocated_dir / f"qq-{i}{binary.suffix}")
                          for i, binary in enumerate(binaries))
        (sdk / "factory.qq").write_text(
            "make() (OwnedFn(uint) uint) uses alloc:\n offset=1\n move |x| { x+offset }\n"
        )
        factory_import = "import std/factory\n"
        (folder / "factory_import_only.qq").write_text(factory_import)
        (folder / "user_factory.qq").write_text(factory_import + "value() uint: 1\n")
        # Load the SDK at the same position in both replays to preserve source indices.
        (folder / "compiler_factory.qq").write_text(factory_import + imports + "main() uint: prs.value()\n")
        factory = ["std/factory.qq"]
        replay = ["compiler_factory.qq"]
        factory_cases = (
            (["factory_import_only.qq"], 0),
            (["user_factory.qq"], 1),
            (factory, 7),
            (replay, 4),
            (replay + factory, 11),
        )
        replay_groups = []
        for files, expected in factory_cases:
            pair = [check(binary, folder, files, expected, 0, bool(expected), trusted_sdk=True)
                    for binary in binaries]
            if expected:
                compare(*pair)
            else:
                assert all(report["ops"] == 0 for report in pair), pair
            if files[0] == replay[0]:
                replay_groups.append(pair[0]["groups"])
        assert replay_groups[0] == replay_groups[1], replay_groups
        for compilers, selections, trusted_sdk in ((binaries, cases, True), (relocated, fallback_cases, False)):
            for files, expected, globals_expected, should_ok in selections:
                pair = [check(binary, folder, files, expected, globals_expected, should_ok, trusted_sdk=trusted_sdk)
                        for binary in compilers]
                if should_ok:
                    compare(*pair)
    for name, clean in (("sort_radix", True), ("str", False)):
        pair = [check_standard_root(binary, ROOT / "std" / (name + ".qq"), clean=clean) for binary in binaries]
        compare(*pair)
    print(f"PASS {len(cases)} paired shadow root selections")
    print(f"PASS {len(fallback_cases)} paired local SDK fallback selections")
    print(f"PASS {len(factory_cases)} paired OwnedFn SDK selections")
    print("PASS 2 explicit standard-library roots")


if __name__ == "__main__":
    main()
